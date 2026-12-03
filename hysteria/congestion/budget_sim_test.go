package congestion

import (
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// A packet-level simulation of several Brutal senders that share a budget, on a
// virtual clock. Every sender has a path of its own with a constant delay,
// random loss, and a token-bucket policer if the lane has a limit. A packet is
// acknowledged or reported lost one round trip after it was sent. The clock
// starts at the real monotonic time, because a sender joins its budget at the
// real time when it is made.

const (
	budgetSimBucket = 100 * time.Millisecond
	budgetSimRate   = 190 * simMbit
)

// A budgetLane is one connection. It has data to send from the time from to the
// time to (to the end if to is zero), and is idle outside of that.
type budgetLane struct {
	rate     float64 // the configured rate of the sender, bytes per second
	from, to time.Duration
	idle     bool // the lane never has data
	// keepAlive is the period of the packets of an idle lane, and keepAlivePackets
	// their number (one if zero). A lane without keepAlive sends nothing when idle.
	keepAlive        time.Duration
	keepAlivePackets int
	// closeAt closes the sender, and vanishAt stops it without Close.
	closeAt, vanishAt time.Duration
	policingAware     bool
	limit             float64 // the rate of a policer on the path of this lane
	// load is the rate of the data of a busy lane, in bytes per second. A lane
	// without load sends all it may.
	load   float64
	weight uint32 // of the sender in the budget
}

type budgetSim struct {
	name     string  // of the budget; no budget if empty
	budget   float64 // bytes per second
	lanes    []budgetLane
	rtt      time.Duration
	loss     float64
	duration time.Duration
	seed     int64
	// observe is called at the start of every bucket, if it is set.
	observe func(elapsed time.Duration)
}

type budgetSimPacket struct {
	number congestion.PacketNumber
	sent   monotime.Time
	lost   bool
}

type budgetSimLane struct {
	budgetLane
	sender        *BrutalSender
	inFlight      []budgetSimPacket
	bytesInFlight congestion.ByteCount
	nextNumber    congestion.PacketNumber
	nextKeepAlive time.Duration
	tokens        float64
	backlog       float64 // the bytes of a lane with load that wait to be sent
	gone          bool
}

// budgetSimResult has the bytes each lane sent and delivered in every bucket.
type budgetSimResult struct {
	sent, delivered [][]congestion.ByteCount
}

// rate is the send rate of a lane over [from, to), in bytes per second.
func (r *budgetSimResult) rate(lane int, from, to time.Duration) float64 {
	return budgetSimSum(r.sent[lane], from, to) / (to - from).Seconds()
}

// total is the send rate of all lanes over [from, to), in bytes per second.
func (r *budgetSimResult) total(from, to time.Duration) float64 {
	var total float64
	for lane := range r.sent {
		total += r.rate(lane, from, to)
	}
	return total
}

func (r *budgetSimResult) goodput(from, to time.Duration) float64 {
	var total float64
	for lane := range r.delivered {
		total += budgetSimSum(r.delivered[lane], from, to) / (to - from).Seconds()
	}
	return total
}

// maxTotal is the highest send rate of all lanes in a window of the given length
// that starts at or after from.
func (r *budgetSimResult) maxTotal(from, window time.Duration) float64 {
	var highest float64
	end := time.Duration(len(r.sent[0])) * budgetSimBucket
	for start := from; start+window <= end; start += budgetSimBucket {
		highest = max(highest, r.total(start, start+window))
	}
	return highest
}

// reached is the time after from of the end of the first bucket in which the
// lane sent at the rate or above it, and -1 if there is none.
func (r *budgetSimResult) reached(lane int, from time.Duration, rate float64) time.Duration {
	for bucket := int(from / budgetSimBucket); bucket < len(r.sent[lane]); bucket++ {
		if float64(r.sent[lane][bucket])/budgetSimBucket.Seconds() >= rate {
			return time.Duration(bucket+1)*budgetSimBucket - from
		}
	}
	return -1
}

func budgetSimSum(buckets []congestion.ByteCount, from, to time.Duration) float64 {
	var sum congestion.ByteCount
	for _, bytes := range buckets[int(from/budgetSimBucket):int(to/budgetSimBucket)] {
		sum += bytes
	}
	return float64(sum)
}

func runBudgetSim(sim budgetSim) *budgetSimResult {
	random := rand.New(rand.NewSource(sim.seed))
	buckets := int(sim.duration / budgetSimBucket)
	result := &budgetSimResult{}
	lanes := make([]*budgetSimLane, len(sim.lanes))
	for i, spec := range sim.lanes {
		lane := &budgetSimLane{budgetLane: spec, nextKeepAlive: time.Duration(i+1) * spec.keepAlive / time.Duration(len(sim.lanes)+1)}
		lane.sender = NewBrutalSenderWithOptions(uint64(spec.rate), simPacketSize, BrutalOptions{
			PolicingAware: spec.policingAware,
			Budget:        sim.name,
			BudgetBPS:     uint64(sim.budget),
			BudgetWeight:  spec.weight,
		})
		lane.sender.SetRTTStatsProvider(&simRTTStats{smoothed: sim.rtt})
		lane.tokens = spec.limit * simBurst.Seconds()
		lanes[i] = lane
		result.sent = append(result.sent, make([]congestion.ByteCount, buckets))
		result.delivered = append(result.delivered, make([]congestion.ByteCount, buckets))
	}
	defer func() {
		for _, lane := range lanes {
			lane.sender.Close()
		}
	}()
	start := monotime.Now()
	var (
		acked []congestion.AckedPacketInfo
		lost  []congestion.LostPacketInfo
	)
	for elapsed := time.Duration(0); elapsed < sim.duration; elapsed += simTick {
		now := start.Add(elapsed)
		bucket := int(elapsed / budgetSimBucket)
		if sim.observe != nil && elapsed%budgetSimBucket == 0 {
			sim.observe(elapsed)
		}
		for i, lane := range lanes {
			if lane.gone {
				continue
			}
			if lane.closeAt > 0 && elapsed >= lane.closeAt {
				lane.sender.Close()
				lane.gone = true
				continue
			}
			if lane.vanishAt > 0 && elapsed >= lane.vanishAt {
				lane.gone = true
				continue
			}
			acked, lost = acked[:0], lost[:0]
			reported := 0
			for _, packet := range lane.inFlight {
				if packet.sent.Add(sim.rtt) > now {
					break
				}
				if packet.lost {
					lost = append(lost, congestion.LostPacketInfo{PacketNumber: packet.number, BytesLost: simPacketSize})
				} else {
					acked = append(acked, congestion.AckedPacketInfo{PacketNumber: packet.number, BytesAcked: simPacketSize, SentTime: packet.sent})
				}
				reported++
			}
			if reported > 0 {
				lane.inFlight = lane.inFlight[reported:]
				priorInFlight := lane.bytesInFlight
				lane.bytesInFlight -= congestion.ByteCount(reported) * simPacketSize
				lane.sender.OnCongestionEventEx(priorInFlight, now, acked, lost)
			}
			lane.tokens = min(lane.tokens+lane.limit*simTick.Seconds(), lane.limit*simBurst.Seconds())

			packets := 0
			busy := !lane.idle && elapsed >= lane.from && (lane.to == 0 || elapsed < lane.to)
			if busy {
				packets = -1
				if lane.load > 0 {
					lane.backlog = min(max(lane.backlog, 0)+lane.load*simTick.Seconds(), lane.load*budgetInterval.Seconds())
					packets = int(lane.backlog / float64(simPacketSize))
				}
			} else if lane.keepAlive > 0 && elapsed >= lane.nextKeepAlive {
				lane.nextKeepAlive += lane.keepAlive
				packets = max(1, lane.keepAlivePackets)
			}
			for packets != 0 && lane.sender.CanSend(lane.bytesInFlight) && lane.sender.HasPacingBudget(now) {
				packets--
				lane.backlog -= float64(simPacketSize)
				packet := budgetSimPacket{number: lane.nextNumber, sent: now}
				lane.nextNumber++
				packet.lost = sim.loss > 0 && random.Float64() < sim.loss
				if lane.limit > 0 {
					if lane.tokens < float64(simPacketSize) {
						packet.lost = true
					} else {
						lane.tokens -= float64(simPacketSize)
					}
				}
				lane.sender.OnPacketSent(now, lane.bytesInFlight, packet.number, simPacketSize, true)
				lane.bytesInFlight += simPacketSize
				lane.inFlight = append(lane.inFlight, packet)
				result.sent[i][bucket] += simPacketSize
				if !packet.lost {
					result.delivered[i][bucket] += simPacketSize
				}
			}
		}
	}
	return result
}

func busyLanes(n int, rate float64) []budgetLane {
	lanes := make([]budgetLane, n)
	for i := range lanes {
		lanes[i].rate = rate
	}
	return lanes
}

func percent(part, whole float64) float64 { return 100 * part / whole }

// requireUnderBudget checks that the lanes together never sent above the budget,
// over the run and in every second of it. Above the budget there is only the
// burst of the pacers: four milliseconds of the budget, and ten packets for
// each lane.
func requireUnderBudget(t *testing.T, result *budgetSimResult, budget float64, duration time.Duration) {
	t.Helper()
	burst := 0.004*budget + float64(len(result.sent)*maxBurstPackets)*float64(simPacketSize)
	if total := result.total(0, duration); total > budget+burst/duration.Seconds() {
		t.Errorf("the lanes sent %.3f Mbit/s over the run, above the budget of %.2f", simMbits(total), simMbits(budget))
	}
	if highest := result.maxTotal(0, time.Second); highest > budget+burst {
		t.Errorf("the lanes sent %.2f Mbit/s in one second, above the budget of %.2f and the bursts of %.2f", simMbits(highest), simMbits(budget), simMbits(burst))
	}
}

// One busy lane has the budget, and 2, 4 and 8 busy lanes have equal parts of it.
func TestBudgetSimBusyLanes(t *testing.T) {
	t.Parallel()
	const duration = 20 * time.Second
	for _, n := range []int{1, 2, 4, 8} {
		t.Run(fmt.Sprintf("lanes=%d", n), func(t *testing.T) {
			t.Parallel()
			result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetSimRate, lanes: busyLanes(n, budgetSimRate), rtt: simRTT, duration: duration})
			total := result.total(time.Second, duration)
			lowest, highest := budgetSimRate, 0.0
			for lane := range n {
				rate := result.rate(lane, time.Second, duration)
				lowest, highest = min(lowest, rate), max(highest, rate)
			}
			fair := budgetSimRate / float64(n)
			t.Logf("%d busy lanes: sum %.2f Mbit/s (%.2f%% of the budget), highest second %.2f Mbit/s, lanes from %.2f to %.2f Mbit/s (fair %.2f)",
				n, simMbits(total), percent(total, budgetSimRate), simMbits(result.maxTotal(0, time.Second)), simMbits(lowest), simMbits(highest), simMbits(fair))
			if n == 1 && total < 0.97*budgetSimRate {
				t.Errorf("one busy lane sent %.2f%% of the budget, under 97%%", percent(total, budgetSimRate))
			}
			if total < 0.95*budgetSimRate {
				t.Errorf("the lanes sent %.2f%% of the budget, under 95%%", percent(total, budgetSimRate))
			}
			if lowest < 0.9*fair || highest > 1.1*fair {
				t.Errorf("a lane is more than 10%% from its fair share")
			}
			requireUnderBudget(t, result, budgetSimRate, duration)
		})
	}
}

// The same lanes without a budget send their own rate each: the simulation has
// the problem the budget is for.
func TestBudgetSimWithoutBudget(t *testing.T) {
	t.Parallel()
	result := runBudgetSim(budgetSim{lanes: busyLanes(2, budgetSimRate), rtt: simRTT, duration: 5 * time.Second})
	total := result.total(time.Second, 5*time.Second)
	t.Logf("2 busy lanes, no budget: sum %.2f Mbit/s", simMbits(total))
	if total < 1.95*budgetSimRate {
		t.Errorf("two lanes without a budget sent %.2f Mbit/s, expected twice the rate", simMbits(total))
	}
}

// Seven idle lanes with keep-alive packets beside one busy lane.
func TestBudgetSimIdleLanes(t *testing.T) {
	t.Parallel()
	const duration = 20 * time.Second
	for _, idle := range []struct {
		name    string
		period  time.Duration
		packets int
		least   float64
	}{
		// The keep-alive of QUIC, and what a tunnel with no user sends.
		{"keep-alive", time.Second, 2, 0.97},
		// A short exchange on every idle lane every two seconds, as a DNS query
		// or a handshake through the lane is.
		{"bursts", 2 * time.Second, 30, 0.95},
	} {
		t.Run(idle.name, func(t *testing.T) {
			t.Parallel()
			lanes := busyLanes(8, budgetSimRate)
			for i := 1; i < 8; i++ {
				lanes[i].idle, lanes[i].keepAlive, lanes[i].keepAlivePackets = true, idle.period, idle.packets
			}
			result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetSimRate, lanes: lanes, rtt: simRTT, duration: duration})
			busy := result.rate(0, time.Second, duration)
			t.Logf("1 busy lane and 7 idle lanes (%d packets every %v): the busy lane sent %.2f Mbit/s (%.2f%% of the budget), all lanes %.2f Mbit/s",
				idle.packets, idle.period, simMbits(busy), percent(busy, budgetSimRate), simMbits(result.total(time.Second, duration)))
			if busy < idle.least*budgetSimRate {
				t.Errorf("the busy lane sent %.2f%% of the budget, under %.0f%%", percent(busy, budgetSimRate), 100*idle.least)
			}
			requireUnderBudget(t, result, budgetSimRate, duration)
		})
	}
}

// A lane that starts beside busy lanes: the time to its fair share.
func TestBudgetSimLaneStarts(t *testing.T) {
	t.Parallel()
	const (
		duration = 20 * time.Second
		startAt  = 10 * time.Second
	)
	for _, test := range []struct {
		name      string
		busy      int
		keepAlive time.Duration
	}{
		// The lane had keep-alive packets before, so it is in the budget with the floor.
		{"1+1", 1, time.Second},
		{"3+1", 3, time.Second},
		{"7+1", 7, time.Second},
		// The lane sent nothing before, so it was taken out of the budget as stale.
		{"1+1-stale", 1, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			lanes := busyLanes(test.busy+1, budgetSimRate)
			lanes[test.busy].from, lanes[test.busy].keepAlive = startAt, test.keepAlive
			result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetSimRate, lanes: lanes, rtt: simRTT, duration: duration})
			fair := budgetSimRate / float64(test.busy+1)
			useful := result.reached(test.busy, startAt, 0.5*fair)
			reached := result.reached(test.busy, startAt, 0.9*fair)
			first := result.rate(test.busy, startAt, startAt+500*time.Millisecond)
			after := result.rate(test.busy, startAt+time.Second, duration)
			t.Logf("a lane starts beside %d busy lanes: half of its fair share after %v, 90%% after %v, %.2f Mbit/s in its first 500 ms, %.2f Mbit/s later (fair %.2f); all lanes %.2f Mbit/s",
				test.busy, useful, reached, simMbits(first), simMbits(after), simMbits(fair), simMbits(result.total(startAt+time.Second, duration)))
			if reached < 0 || reached > 500*time.Millisecond {
				t.Errorf("the lane had 90%% of its fair share after %v, not within 500 ms", reached)
			}
			if after < 0.9*fair || after > 1.1*fair {
				t.Errorf("the lane sent %.2f Mbit/s later, more than 10%% from its fair share", simMbits(after))
			}
			requireUnderBudget(t, result, budgetSimRate, duration)
		})
	}
}

// A lane starts at the floor beside a busy lane, on a path with a round trip so
// short that the floor gives a congestion window of less than one byte: the
// loopback interface, or a LAN, with a small budget. The window of a sender is
// never under two packets, so the lane still sends and its share grows.
func TestBudgetSimLaneStartsOnShortPath(t *testing.T) {
	t.Parallel()
	const (
		budgetRate = 8 * simMbit
		duration   = 3 * time.Second
		startAt    = time.Second
	)
	lanes := busyLanes(2, budgetRate)
	lanes[1].from = startAt
	result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetRate, lanes: lanes, rtt: 100 * time.Microsecond, duration: duration})
	fair := budgetRate / 2.0
	reached := result.reached(1, startAt, 0.9*fair)
	after := result.rate(1, startAt+time.Second, duration)
	t.Logf("a lane starts beside a busy lane on a 100 µs path: 90%% of its fair share after %v, %.2f Mbit/s later (fair %.2f)", reached, simMbits(after), simMbits(fair))
	if reached < 0 || reached > 500*time.Millisecond {
		t.Errorf("the lane had 90%% of its fair share after %v, not within 500 ms", reached)
	}
	if after < 0.9*fair || after > 1.1*fair {
		t.Errorf("the lane sent %.2f Mbit/s later, more than 10%% from its fair share", simMbits(after))
	}
	requireUnderBudget(t, result, budgetRate, duration)
}

// A lane that stops beside a busy lane: the time until the other has the budget.
// The lane stops sending, or its sender is closed, or it disappears without Close.
func TestBudgetSimLaneStops(t *testing.T) {
	t.Parallel()
	const (
		duration = 20 * time.Second
		stopAt   = 10 * time.Second
	)
	for _, test := range []struct {
		name string
		stop func(lane *budgetLane)
	}{
		{"idle", func(lane *budgetLane) { lane.to, lane.keepAlive = stopAt, time.Second }},
		{"closed", func(lane *budgetLane) { lane.closeAt = stopAt }},
		{"vanished", func(lane *budgetLane) { lane.vanishAt = stopAt }},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			lanes := busyLanes(2, budgetSimRate)
			test.stop(&lanes[1])
			name := testBudgetName(t)
			result := runBudgetSim(budgetSim{name: name, budget: budgetSimRate, lanes: lanes, rtt: simRTT, duration: duration})
			reached := result.reached(0, stopAt, 0.95*budgetSimRate)
			before := result.rate(0, time.Second, stopAt)
			after := result.rate(0, stopAt+time.Second, duration)
			t.Logf("a lane stops (%s) beside a busy lane: the busy lane sent %.2f Mbit/s before, had 95%% of the budget after %v, and sent %.2f Mbit/s (%.2f%%) later",
				test.name, simMbits(before), reached, simMbits(after), percent(after, budgetSimRate))
			if reached < 0 || reached > 500*time.Millisecond {
				t.Errorf("the busy lane had 95%% of the budget after %v, not within 500 ms", reached)
			}
			if after < 0.97*budgetSimRate {
				t.Errorf("the busy lane sent %.2f%% of the budget later, under 97%%", percent(after, budgetSimRate))
			}
			requireUnderBudget(t, result, budgetSimRate, duration)
		})
	}
}

// Lanes with different rates of their own: a lane never sends above its rate,
// and what it does not take goes to the others in equal parts.
func TestBudgetSimOwnRates(t *testing.T) {
	t.Parallel()
	const duration = 20 * time.Second
	rates := []float64{20 * simMbit, 40 * simMbit, 190 * simMbit, 190 * simMbit}
	want := []float64{20 * simMbit, 40 * simMbit, 65 * simMbit, 65 * simMbit}
	lanes := make([]budgetLane, len(rates))
	for i, rate := range rates {
		lanes[i].rate = rate
	}
	result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetSimRate, lanes: lanes, rtt: simRTT, duration: duration})
	for lane := range lanes {
		rate := result.rate(lane, time.Second, duration)
		t.Logf("lane with a rate of %.0f Mbit/s sent %.2f Mbit/s, expected %.0f", simMbits(rates[lane]), simMbits(rate), simMbits(want[lane]))
		if rate > 1.001*rates[lane] {
			t.Errorf("lane %d sent %.2f Mbit/s, above its own rate", lane, simMbits(rate))
		}
		if rate < 0.95*want[lane] || rate > 1.05*want[lane] {
			t.Errorf("lane %d sent %.2f Mbit/s, more than 5%% from %.0f", lane, simMbits(rate), simMbits(want[lane]))
		}
	}
	requireUnderBudget(t, result, budgetSimRate, duration)
}

// Random loss: the loss compensation of Brutal works inside the share. Lanes
// that are held by the budget send the budget and no more, and lanes with rates
// under their shares send their rate and the compensation, as without a budget.
func TestBudgetSimLossCompensation(t *testing.T) {
	t.Parallel()
	const duration = 20 * time.Second
	t.Run("held-by-the-budget", func(t *testing.T) {
		t.Parallel()
		result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetSimRate, lanes: busyLanes(2, budgetSimRate), rtt: simRTT, loss: 0.05, duration: duration, seed: 1})
		total, goodput := result.total(time.Second, duration), result.goodput(time.Second, duration)
		t.Logf("2 busy lanes, 5%% random loss: sum %.2f Mbit/s (%.2f%% of the budget), delivered %.2f Mbit/s", simMbits(total), percent(total, budgetSimRate), simMbits(goodput))
		if total < 0.95*budgetSimRate {
			t.Errorf("the lanes sent %.2f%% of the budget, under 95%%", percent(total, budgetSimRate))
		}
		requireUnderBudget(t, result, budgetSimRate, duration)
	})
	t.Run("under-the-budget", func(t *testing.T) {
		t.Parallel()
		const rate = 50 * simMbit
		result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetSimRate, lanes: busyLanes(2, rate), rtt: simRTT, loss: 0.05, duration: duration, seed: 1})
		without := runBudgetSim(budgetSim{lanes: busyLanes(2, rate), rtt: simRTT, loss: 0.05, duration: duration, seed: 1})
		for lane := range 2 {
			with, plain := result.rate(lane, 6*time.Second, duration), without.rate(lane, 6*time.Second, duration)
			t.Logf("lane at 50 Mbit/s, 5%% random loss: sent %.2f Mbit/s with the budget and %.2f without", simMbits(with), simMbits(plain))
			if with < 0.99*plain || with > 1.01*plain {
				t.Errorf("lane %d sent %.2f Mbit/s with the budget and %.2f without", lane, simMbits(with), simMbits(plain))
			}
		}
		requireUnderBudget(t, result, budgetSimRate, duration)
	})
}

// The policing-aware mode and the budget together. The controller asks for a
// rate and the budget caps it.
func TestBudgetSimPolicingAware(t *testing.T) {
	t.Parallel()
	const duration = 60 * time.Second
	// The path of the only lane carries less than the budget: the controller
	// finds the limit, as it does without a budget.
	t.Run("limit-under-the-budget", func(t *testing.T) {
		t.Parallel()
		lanes := []budgetLane{{rate: budgetSimRate, policingAware: true, limit: simLimit}}
		result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetSimRate, lanes: lanes, rtt: simRTT, duration: duration})
		sent, goodput := result.total(15*time.Second, duration), result.goodput(15*time.Second, duration)
		t.Logf("1 lane, policer at 115 Mbit/s under a budget of 190: after 15 s sent %.2f Mbit/s, delivered %.2f, loss %.2f%%",
			simMbits(sent), simMbits(goodput), 100*(1-goodput/sent))
		if goodput < 0.9*simLimit || 1-goodput/sent > 0.03 {
			t.Errorf("the lane did not settle at the limit of its path")
		}
		requireUnderBudget(t, result, budgetSimRate, duration)
	})
	// Two lanes under a budget that their paths carry: the budget holds each at
	// half, and the controllers must not take that for a limit of the path.
	t.Run("held-by-the-budget", func(t *testing.T) {
		t.Parallel()
		lanes := busyLanes(2, budgetSimRate)
		lanes[0].policingAware, lanes[1].policingAware = true, true
		result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetSimRate, lanes: lanes, rtt: simRTT, loss: 0.03, duration: duration, seed: 1})
		total := result.total(time.Second, duration)
		t.Logf("2 policing-aware lanes, 3%% random loss: sum %.2f Mbit/s (%.2f%% of the budget), lanes %.2f and %.2f Mbit/s",
			simMbits(total), percent(total, budgetSimRate), simMbits(result.rate(0, time.Second, duration)), simMbits(result.rate(1, time.Second, duration)))
		if total < 0.95*budgetSimRate {
			t.Errorf("the lanes sent %.2f%% of the budget, under 95%%", percent(total, budgetSimRate))
		}
		requireUnderBudget(t, result, budgetSimRate, duration)
	})
}

// The statistics of the budget while lanes work, stop, are closed and vanish:
// Sent never falls and ends at what the lanes sent, the shares stay under the
// rate, and the demand is above the rate while busy lanes are held.
func TestBudgetSimStats(t *testing.T) {
	t.Parallel()
	const (
		duration = 15 * time.Second
		stopAt   = 5 * time.Second
	)
	lanes := busyLanes(4, budgetSimRate)
	lanes[1].closeAt = stopAt
	lanes[2].vanishAt = stopAt
	lanes[3].to, lanes[3].keepAlive = stopAt, time.Second
	name := testBudgetName(t)
	var last SharedBudgetStats
	result := runBudgetSim(budgetSim{
		name: name, budget: budgetSimRate, lanes: lanes, rtt: simRTT, duration: duration,
		observe: func(elapsed time.Duration) {
			stats, _ := LookupSharedBudget(name)
			if stats.Sent < last.Sent {
				t.Errorf("at %v: Sent fell from %d to %d", elapsed, last.Sent, stats.Sent)
			}
			if stats.Allocated > stats.Rate {
				t.Errorf("at %v: the shares are %d B/s, above the rate of %d", elapsed, stats.Allocated, stats.Rate)
			}
			switch elapsed {
			case stopAt - time.Second:
				if stats.Senders != 4 || float64(stats.Demand) < 3.9*budgetSimRate {
					t.Errorf("four busy lanes: %+v, want 4 senders and a demand of about 4 budgets", stats)
				}
			case duration - time.Second:
				// The closed lane left at once, the vanished one after budgetStale.
				if stats.Senders != 2 || float64(stats.Demand) < budgetSimRate {
					t.Errorf("one busy lane and one idle lane: %+v, want 2 senders and a demand above the rate", stats)
				}
			}
			last = stats
		},
	})
	var sent float64
	for lane := range lanes {
		sent += budgetSimSum(result.sent[lane], 0, duration)
	}
	stats, _ := LookupSharedBudget(name)
	t.Logf("the lanes sent %.0f bytes, the budget counted %d; at the end %+v", sent, stats.Sent, stats)
	if float64(stats.Sent) != sent {
		t.Errorf("the budget counted %d bytes, the lanes sent %.0f", stats.Sent, sent)
	}
	if stats.Senders != 0 || stats.Rate != 0 || stats.Allocated != 0 || stats.Demand != 0 {
		t.Errorf("after every lane was closed the budget is %+v", stats)
	}
}
