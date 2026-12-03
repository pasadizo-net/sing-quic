package congestion

import (
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// A packet-level simulation of one Brutal sender and one path, on a virtual
// clock. The path is, in this order or the other: random loss, and a limit that
// is a token-bucket policer (it drops what is above its rate) or a shaper (a
// drop-tail queue served at its rate). A constant delay follows. Every packet
// that arrives is acknowledged at once, and a lost packet is reported with the
// next acknowledgment after it, as the packet threshold of QUIC does.

const (
	simPacketSize = congestion.ByteCount(1200)
	simTick       = time.Millisecond
	simMbit       = 1e6 / 8 // bytes per second
)

type simRTTStats struct{ smoothed time.Duration }

func (r *simRTTStats) MinRTT() time.Duration        { return r.smoothed }
func (r *simRTTStats) LatestRTT() time.Duration     { return r.smoothed }
func (r *simRTTStats) SmoothedRTT() time.Duration   { return r.smoothed }
func (r *simRTTStats) MeanDeviation() time.Duration { return 0 }
func (r *simRTTStats) MaxAckDelay() time.Duration   { return 0 }
func (r *simRTTStats) PTO(bool) time.Duration       { return 2 * r.smoothed }
func (r *simRTTStats) UpdateRTT(_, _ time.Duration) {}
func (r *simRTTStats) SetMaxAckDelay(time.Duration) {}
func (r *simRTTStats) SetInitialRTT(time.Duration)  {}
func (r *simRTTStats) sample(rtt time.Duration)     { r.smoothed += (rtt - r.smoothed) / 8 }

func simMbits(bytesPerSecond float64) float64 { return bytesPerSecond / simMbit }

// simStep is the state of the path from a time on. A zero limit is no limit.
type simStep struct {
	from   time.Duration
	limit  float64 // bytes per second
	loss   float64 // random loss ratio
	shaper bool    // the limit is a queue, not a policer
}

type simPath struct {
	steps []simStep
	rtt   time.Duration
	// lossAfterLimit puts the random loss behind the limit instead of before it.
	lossAfterLimit bool
	// burst is how long the limit's rate fills the bucket of the policer, or the
	// queue of the shaper.
	burst time.Duration
	// appRate limits what the application has to send, in bytes per second. Zero
	// is an application that always has data.
	appRate float64
	// appPattern, if set, gives the rate of the application at a time in place of
	// appRate. Zero is an application that has nothing to send then, and a
	// negative value one that always has data.
	appPattern func(elapsed time.Duration) float64
	// startRate, if set, is the rate the controller starts with, in bytes per
	// second: the state after earlier verdicts.
	startRate float64
}

type simPacket struct {
	number congestion.PacketNumber
	sent   monotime.Time
	due    monotime.Time
	lost   bool
}

type simSecond struct {
	sent, delivered congestion.ByteCount
	// rate is the steady rate of the controller at the end of the second.
	rate float64
}

type simResult struct {
	seconds []simSecond
}

// rates gives the send rate and the delivered rate in bytes per second, and the
// loss ratio, over the seconds [from, to).
func (r *simResult) rates(from, to int) (sendRate, goodput, loss float64) {
	var sent, delivered congestion.ByteCount
	for _, second := range r.seconds[from:to] {
		sent += second.sent
		delivered += second.delivered
	}
	seconds := float64(to - from)
	return float64(sent) / seconds, float64(delivered) / seconds, 1 - float64(delivered)/float64(sent)
}

func (r *simResult) maxSendRate() float64 {
	var maxSent congestion.ByteCount
	for _, second := range r.seconds {
		maxSent = max(maxSent, second.sent)
	}
	return float64(maxSent)
}

func runSim(path simPath, target float64, policingAware bool, duration time.Duration, seed int64) *simResult {
	random := rand.New(rand.NewSource(seed))
	rttStats := &simRTTStats{smoothed: path.rtt}
	sender := NewBrutalSenderWithPolicing(uint64(target), simPacketSize, policingAware, false, nil)
	sender.SetRTTStatsProvider(rttStats)
	if path.startRate > 0 && sender.policing != nil {
		sender.policing.rate = path.startRate
	}

	const start = monotime.Time(time.Hour)
	result := &simResult{seconds: make([]simSecond, int(duration/time.Second))}
	var (
		now           = start
		step          simStep
		nextStep      int
		tokens        float64
		tokensAt      = start
		queueFreeAt   = start
		appBudget     float64
		bytesInFlight congestion.ByteCount
		nextNumber    congestion.PacketNumber
		inFlight      []simPacket
		acked         []congestion.AckedPacketInfo
		lost          []congestion.LostPacketInfo
	)
	randomLoss := func() bool {
		return step.loss > 0 && random.Float64() < step.loss
	}
	// limited reports whether the limit drops the packet, and how long it waits.
	limited := func() (bool, time.Duration) {
		if step.limit == 0 {
			return false, 0
		}
		size := float64(simPacketSize)
		if step.shaper {
			wait := max(0, queueFreeAt.Sub(now))
			if wait > path.burst {
				return true, 0
			}
			service := time.Duration(size / step.limit * float64(time.Second))
			queueFreeAt = now.Add(wait + service)
			return false, wait + service
		}
		tokens = min(tokens+step.limit*now.Sub(tokensAt).Seconds(), step.limit*path.burst.Seconds())
		tokensAt = now
		if tokens < size {
			return true, 0
		}
		tokens -= size
		return false, 0
	}
	for elapsed := time.Duration(0); elapsed < duration; elapsed += simTick {
		now = start.Add(elapsed)
		second := &result.seconds[int(elapsed/time.Second)]
		for nextStep < len(path.steps) && path.steps[nextStep].from <= elapsed {
			step = path.steps[nextStep]
			nextStep++
			tokens, tokensAt = step.limit*path.burst.Seconds(), now
		}

		acked, lost = acked[:0], lost[:0]
		delivered := 0
		for i, packet := range inFlight {
			if !packet.lost && packet.due > now {
				break
			}
			if packet.lost {
				// Reported with the next acknowledgment.
				if i == len(inFlight)-1 || inFlight[i+1].due > now && !laterAckDue(inFlight[i+1:], now) {
					break
				}
				lost = append(lost, congestion.LostPacketInfo{PacketNumber: packet.number, BytesLost: simPacketSize})
			} else {
				rttStats.sample(packet.due.Sub(packet.sent))
				acked = append(acked, congestion.AckedPacketInfo{PacketNumber: packet.number, BytesAcked: simPacketSize, SentTime: packet.sent})
			}
			delivered = i + 1
		}
		if delivered > 0 {
			inFlight = inFlight[delivered:]
			priorInFlight := bytesInFlight
			bytesInFlight -= congestion.ByteCount(len(acked)+len(lost)) * simPacketSize
			sender.OnCongestionEventEx(priorInFlight, now, acked, lost)
		}

		appRate := path.appRate
		if path.appPattern != nil {
			appRate = path.appPattern(elapsed)
		}
		appBudget = min(appBudget+appRate*simTick.Seconds(), appRate*0.01)
		for sender.CanSend(bytesInFlight) && sender.HasPacingBudget(now) {
			if path.appPattern != nil && appRate == 0 {
				break
			}
			if appRate > 0 {
				if appBudget < float64(simPacketSize) {
					break
				}
				appBudget -= float64(simPacketSize)
			}
			packet := simPacket{number: nextNumber, sent: now}
			nextNumber++
			var wait time.Duration
			if path.lossAfterLimit {
				packet.lost, wait = limited()
				packet.lost = packet.lost || randomLoss()
			} else if packet.lost = randomLoss(); !packet.lost {
				packet.lost, wait = limited()
			}
			packet.due = now.Add(path.rtt + wait)
			sender.OnPacketSent(now, bytesInFlight, packet.number, simPacketSize, true)
			bytesInFlight += simPacketSize
			inFlight = append(inFlight, packet)
			second.sent += simPacketSize
			if !packet.lost {
				second.delivered += simPacketSize
			}
		}
		if sender.policing != nil {
			second.rate = sender.policing.rate
		}
	}
	return result
}

// laterAckDue reports whether a packet after a lost one is acknowledged by now.
func laterAckDue(packets []simPacket, now monotime.Time) bool {
	for _, packet := range packets {
		if !packet.lost {
			return packet.due <= now
		}
	}
	return false
}

const (
	simTarget = 200 * simMbit
	simLimit  = 115 * simMbit // 57.5 % of the target, as measured on 2026-12-02
	simRTT    = 100 * time.Millisecond
	simBurst  = 50 * time.Millisecond
)

var simSeeds = []int64{1, 2, 3}

func forEachSeed(t *testing.T, run func(t *testing.T, seed int64)) {
	t.Helper()
	for _, seed := range simSeeds {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			t.Parallel()
			run(t, seed)
		})
	}
}

func requireNeverAboveTarget(t *testing.T, result *simResult) {
	t.Helper()
	// One second can hold the burst the pacer allows on top of the rate.
	if maxRate := result.maxSendRate(); maxRate > 1.01*simTarget {
		t.Errorf("sent %.1f Mbit/s in one second, above the configured %.1f", simMbits(maxRate), simMbits(simTarget))
	}
}

// Random loss and no limit: the sender must keep the configured rate.
func TestPolicingAwareRandomLossKeepsRate(t *testing.T) {
	t.Parallel()
	forEachSeed(t, func(t *testing.T, seed int64) {
		path := simPath{rtt: simRTT, burst: simBurst, steps: []simStep{{loss: 0.05}}}
		result := runSim(path, simTarget, true, 90*time.Second, seed)
		sendRate, goodput, loss := result.rates(0, 90)
		t.Logf("5%% random loss, no limit: send %.1f Mbit/s, goodput %.1f Mbit/s, loss %.2f%%", simMbits(sendRate), simMbits(goodput), 100*loss)
		if sendRate < 0.95*simTarget {
			t.Errorf("send rate %.1f Mbit/s is under 95%% of the target", simMbits(sendRate))
		}
		if steady := result.seconds[89].rate; steady != simTarget {
			t.Errorf("the steady rate ended at %.1f Mbit/s, not at the target", simMbits(steady))
		}
		requireNeverAboveTarget(t, result)
	})
}

// Random loss that changes between 3 % and 6 %, as the house line has at times.
func TestPolicingAwareChangingRandomLossKeepsRate(t *testing.T) {
	t.Parallel()
	forEachSeed(t, func(t *testing.T, seed int64) {
		path := simPath{rtt: simRTT, burst: simBurst}
		for from := time.Duration(0); from < 90*time.Second; from += 7 * time.Second {
			loss := 0.03
			if (from/(7*time.Second))%2 == 1 {
				loss = 0.06
			}
			path.steps = append(path.steps, simStep{from: from, loss: loss})
		}
		result := runSim(path, simTarget, true, 90*time.Second, seed)
		sendRate, goodput, loss := result.rates(0, 90)
		t.Logf("3%% to 6%% random loss, no limit: send %.1f Mbit/s, goodput %.1f Mbit/s, loss %.2f%%", simMbits(sendRate), simMbits(goodput), 100*loss)
		if sendRate < 0.95*simTarget {
			t.Errorf("send rate %.1f Mbit/s is under 95%% of the target", simMbits(sendRate))
		}
		requireNeverAboveTarget(t, result)
	})
}

// A limit at 57.5 % of the configured rate and no random loss, the measured
// case: the sender must settle at the limit with low loss.
func TestPolicingAwarePolicerSettlesAtLimit(t *testing.T) {
	t.Parallel()
	for _, limit := range []struct {
		name   string
		shaper bool
		burst  time.Duration
	}{
		{"policer", false, simBurst},
		// A bucket this deep gives every probe more than the path carries for long.
		{"policer-burst-500ms", false, 500 * time.Millisecond},
		{"shaper", true, simBurst},
	} {
		t.Run(limit.name, func(t *testing.T) {
			t.Parallel()
			forEachSeed(t, func(t *testing.T, seed int64) {
				path := simPath{rtt: simRTT, burst: limit.burst, steps: []simStep{{limit: simLimit, shaper: limit.shaper}}}
				result := runSim(path, simTarget, true, 90*time.Second, seed)
				settled := -1
				for second := range result.seconds {
					if result.seconds[second].rate <= 1.05*simLimit {
						settled = second
						break
					}
				}
				_, _, lossStart := result.rates(0, 10)
				sendRate, goodput, loss := result.rates(10, 90)
				t.Logf("%s at 115 Mbit/s: rate at the limit after %d s, loss %.2f%% in the first 10 s; after them send %.1f Mbit/s, goodput %.1f Mbit/s, loss %.2f%%",
					limit.name, settled, 100*lossStart, simMbits(sendRate), simMbits(goodput), 100*loss)
				if settled < 0 || settled > 10 {
					t.Errorf("the rate was not at the limit within 10 s (%d)", settled)
				}
				if loss > 0.03 {
					t.Errorf("loss %.2f%% is above 3%%", 100*loss)
				}
				if goodput < 0.9*simLimit {
					t.Errorf("goodput %.1f Mbit/s is under 90%% of the limit", simMbits(goodput))
				}
				requireNeverAboveTarget(t, result)
			})
		})
	}
}

// The same path without the mode, to show that the simulation has the problem
// the mode is for: Brutal sends the target and more into the limit.
func TestBrutalWithoutPolicingAwareOverdrivesPolicer(t *testing.T) {
	t.Parallel()
	path := simPath{rtt: simRTT, burst: simBurst, steps: []simStep{{limit: simLimit}}}
	result := runSim(path, simTarget, false, 30*time.Second, 1)
	sendRate, goodput, loss := result.rates(10, 30)
	t.Logf("policer at 115 Mbit/s, mode off: send %.1f Mbit/s, goodput %.1f Mbit/s, loss %.2f%%", simMbits(sendRate), simMbits(goodput), 100*loss)
	if sendRate < simTarget || loss < 0.4 {
		t.Errorf("send %.1f Mbit/s with loss %.2f%%: the plain sender is expected to send above the target and lose over 40%%", simMbits(sendRate), 100*loss)
	}
}

// A limit and random loss together, in both orders. The most that can arrive is
// the limit less the random loss when the loss is behind the limit, and the
// limit itself when the loss is before it.
func TestPolicingAwarePolicerWithRandomLoss(t *testing.T) {
	t.Parallel()
	for _, lossAfterLimit := range []bool{false, true} {
		name, best := "loss-before-limit", simLimit
		if lossAfterLimit {
			name, best = "loss-after-limit", 0.95*simLimit
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachSeed(t, func(t *testing.T, seed int64) {
				path := simPath{rtt: simRTT, burst: simBurst, lossAfterLimit: lossAfterLimit, steps: []simStep{{limit: simLimit, loss: 0.05}}}
				result := runSim(path, simTarget, true, 90*time.Second, seed)
				sendRate, goodput, loss := result.rates(10, 90)
				t.Logf("policer at 115 Mbit/s and 5%% random loss (%s): after 10 s send %.1f Mbit/s, goodput %.1f Mbit/s of %.1f, loss %.2f%%",
					name, simMbits(sendRate), simMbits(goodput), simMbits(best), 100*loss)
				// The random 5 %, and at most 3 % from the limit.
				if loss > 0.08 {
					t.Errorf("loss %.2f%% is above 8%%", 100*loss)
				}
				if goodput < 0.9*best {
					t.Errorf("goodput %.1f Mbit/s is under 90%% of the %.1f that can arrive", simMbits(goodput), simMbits(best))
				}
				requireNeverAboveTarget(t, result)
			})
		})
	}
}

// A limit that goes away later: the sender must find the configured rate again.
func TestPolicingAwareLimitLifts(t *testing.T) {
	t.Parallel()
	for _, loss := range []float64{0, 0.05} {
		t.Run(fmt.Sprintf("loss=%.2f", loss), func(t *testing.T) {
			t.Parallel()
			forEachSeed(t, func(t *testing.T, seed int64) {
				const lift = 60
				path := simPath{rtt: simRTT, burst: simBurst, steps: []simStep{
					{limit: simLimit, loss: loss},
					{from: lift * time.Second, loss: loss},
				}}
				result := runSim(path, simTarget, true, 120*time.Second, seed)
				_, goodput, lossBefore := result.rates(10, lift)
				recovered := -1
				for second := lift; second < len(result.seconds); second++ {
					if result.seconds[second].rate >= simTarget {
						recovered = second - lift
						break
					}
				}
				sendRate, _, _ := result.rates(105, 120)
				t.Logf("policer at 115 Mbit/s that lifts at %d s, %.0f%% random loss: before, goodput %.1f Mbit/s and loss %.2f%%; at the target again after %d s; send %.1f Mbit/s in the last 15 s",
					lift, 100*loss, simMbits(goodput), 100*lossBefore, recovered, simMbits(sendRate))
				if lossBefore > loss+0.03 {
					t.Errorf("loss %.2f%% under the limit is above %.0f%%", 100*lossBefore, 100*(loss+0.03))
				}
				if goodput < 0.9*(1-loss)*simLimit {
					t.Errorf("goodput %.1f Mbit/s under the limit is under 90%% of what can arrive", simMbits(goodput))
				}
				if recovered < 0 || recovered > 45 {
					t.Errorf("the rate was not at the target again within 45 s of the lift (%d)", recovered)
				}
				if sendRate < 0.95*simTarget {
					t.Errorf("send rate %.1f Mbit/s in the last 15 s is under 95%% of the target", simMbits(sendRate))
				}
				requireNeverAboveTarget(t, result)
			})
		})
	}
}

// A limit that appears under random loss: the sender must find it, although the
// earlier tests said that the loss was random.
func TestPolicingAwareLimitAppears(t *testing.T) {
	t.Parallel()
	forEachSeed(t, func(t *testing.T, seed int64) {
		path := simPath{rtt: simRTT, burst: simBurst, steps: []simStep{
			{loss: 0.05},
			{from: 50 * time.Second, limit: simLimit, loss: 0.05},
		}}
		result := runSim(path, simTarget, true, 90*time.Second, seed)
		sendRate, goodput, loss := result.rates(60, 90)
		t.Logf("policer at 115 Mbit/s that appears at 50 s under 5%% random loss: 10 s later send %.1f Mbit/s, goodput %.1f Mbit/s, loss %.2f%%", simMbits(sendRate), simMbits(goodput), 100*loss)
		if loss > 0.08 {
			t.Errorf("loss %.2f%% is above 8%%", 100*loss)
		}
		if goodput < 0.9*simLimit {
			t.Errorf("goodput %.1f Mbit/s is under 90%% of the limit", simMbits(goodput))
		}
		requireNeverAboveTarget(t, result)
	})
}

// An application that sends 12 Mbit/s through the same limit loses nothing, so
// the rate must stay at the target for the time it has more to send.
func TestPolicingAwareAppLimitedKeepsRate(t *testing.T) {
	t.Parallel()
	path := simPath{rtt: simRTT, burst: simBurst, appRate: 12 * simMbit, steps: []simStep{{limit: simLimit, loss: 0.05}}}
	result := runSim(path, simTarget, true, 60*time.Second, 1)
	sendRate, _, loss := result.rates(0, 60)
	t.Logf("application at 12 Mbit/s, policer at 115 Mbit/s, 5%% random loss: send %.1f Mbit/s, loss %.2f%%", simMbits(sendRate), 100*loss)
	if steady := result.seconds[59].rate; steady != simTarget {
		t.Errorf("the steady rate ended at %.1f Mbit/s, not at the target", simMbits(steady))
	}
}

// simBurstyApp is the traffic of one host on a connection that is up for hours:
// idle most of the time, with bursts of some hundred milliseconds to some seconds
// at rates from 0.2 to 40 Mbit/s. From fullFrom on it always has data (an upload).
func simBurstyApp(seed int64, fullFrom time.Duration) func(time.Duration) float64 {
	const slot = 100 * time.Millisecond
	random := rand.New(rand.NewSource(seed))
	rates := make([]float64, int(fullFrom/slot))
	for i := 0; i < len(rates); {
		idle := 5 + random.Intn(100)
		i += idle
		burst := 2 + random.Intn(30)
		rate := (0.2 + 39.8*random.Float64()*random.Float64()) * simMbit
		for j := 0; j < burst && i < len(rates); j++ {
			rates[i] = rate
			i++
		}
	}
	return func(elapsed time.Duration) float64 {
		if elapsed >= fullFrom {
			return -1
		}
		return rates[int(elapsed/slot)]
	}
}

// simLossEpisodes is a path without a limit under the target, with short
// episodes of random loss: 2 to 9 seconds of 2 to 10 % every 20 seconds.
func simLossEpisodes(seed int64, duration time.Duration) []simStep {
	random := rand.New(rand.NewSource(seed))
	var steps []simStep
	for from := time.Duration(0); from < duration; from += 20 * time.Second {
		length := time.Duration(2000+random.Intn(7000)) * time.Millisecond
		steps = append(steps,
			simStep{from: from, loss: 0.0004},
			simStep{from: from + 10*time.Second, loss: 0.02 + 0.08*random.Float64()},
			simStep{from: from + 10*time.Second + length, loss: 0.0004})
	}
	return steps
}

// A connection that carries bursty traffic for a long time, on a path that
// sometimes loses packets and has no limit, must still have its rate when an
// upload starts. On 2026-12-03 a connection of five hours had 43 kB/s of 100 Mbit/s.
func TestPolicingAwareBurstyAppKeepsRate(t *testing.T) {
	forEachSeed(t, func(t *testing.T, seed int64) {
		const quiet, upload = 20 * time.Minute, 30 * time.Second
		path := simPath{rtt: simRTT, burst: simBurst, steps: simLossEpisodes(seed, quiet), appPattern: simBurstyApp(seed, quiet)}
		result := runSim(path, simTarget, true, quiet+upload, seed)
		before := int(quiet / time.Second)
		lowest := simTarget
		for _, second := range result.seconds[:before] {
			lowest = min(lowest, second.rate)
		}
		sendRate, _, _ := result.rates(before+10, before+30)
		t.Logf("after 20 minutes of bursts: the rate was %.2f Mbit/s at its lowest and %.2f at the end, the upload sent %.1f Mbit/s",
			simMbits(lowest), simMbits(result.seconds[before-1].rate), simMbits(sendRate))
		if sendRate < 0.9*simTarget {
			t.Errorf("the upload sent %.1f Mbit/s, under 90 %% of the target", simMbits(sendRate))
		}
		requireNeverAboveTarget(t, result)
	})
}

// The same with many more hours of traffic than one seed gives: no verdict in
// 40 runs of 20 minutes may lower the rate under half of the target.
func TestPolicingAwareBurstyAppManySeeds(t *testing.T) {
	t.Parallel()
	const quiet = 20 * time.Minute
	lowered := 0
	for seed := int64(100); seed < 140; seed++ {
		path := simPath{rtt: simRTT, burst: simBurst, steps: simLossEpisodes(seed, quiet), appPattern: simBurstyApp(seed, quiet)}
		result := runSim(path, simTarget, true, quiet, seed)
		lowest := simTarget
		for _, second := range result.seconds {
			lowest = min(lowest, second.rate)
		}
		if lowest < simTarget {
			lowered++
			t.Logf("seed %d: the rate went to %.1f Mbit/s", seed, simMbits(lowest))
		}
		if lowest < 0.5*simTarget {
			t.Errorf("seed %d: the rate went to %.1f Mbit/s, under half of the target", seed, simMbits(lowest))
		}
	}
	t.Logf("%d of 40 runs lowered the rate", lowered)
}

// A rate that is very low, whatever brought it there, must come back when the
// path carries more. At 30 kB/s a period of one second holds 25 packets, fewer
// than a period needs to count, so the period must grow with a low rate.
func TestPolicingAwareLowRateComesBack(t *testing.T) {
	forEachSeed(t, func(t *testing.T, seed int64) {
		path := simPath{rtt: simRTT, burst: simBurst, startRate: 30000, steps: []simStep{{loss: 0.0004}}}
		result := runSim(path, simTarget, true, 120*time.Second, seed)
		reached := -1
		for i, second := range result.seconds {
			if second.rate >= simTarget {
				reached = i
				break
			}
		}
		t.Logf("from 30 kB/s: the rate was %.2f Mbit/s after 30 s and reached the target after %d s", simMbits(result.seconds[29].rate), reached)
		if reached < 0 {
			t.Errorf("the rate ended at %.2f Mbit/s, not at the target", simMbits(result.seconds[119].rate))
		}
	})
}

// An application that sends 60 Mbit/s through a policer at 50 never fills the
// target, and still loses a sixth of its packets for as long as it sends. The
// rate must come down to the limit.
func TestPolicingAwareAppLimitedAboveLimit(t *testing.T) {
	forEachSeed(t, func(t *testing.T, seed int64) {
		const limit = 50 * simMbit
		path := simPath{rtt: simRTT, burst: simBurst, appRate: 60 * simMbit, steps: []simStep{{limit: limit, loss: 0.002}}}
		result := runSim(path, simTarget, true, 60*time.Second, seed)
		sendRate, goodput, loss := result.rates(30, 60)
		t.Logf("application at 60 Mbit/s, policer at 50: send %.1f Mbit/s, goodput %.1f, loss %.2f%%", simMbits(sendRate), simMbits(goodput), 100*loss)
		if loss > 0.03 {
			t.Errorf("loss %.2f%% after 30 s, the rate did not come down to the limit", 100*loss)
		}
		if goodput < 0.9*limit {
			t.Errorf("goodput %.1f Mbit/s, under 90 %% of the limit", simMbits(goodput))
		}
	})
}

// An upload through episodes of random loss, on a path without a limit. An
// episode that ends while a test runs looks like a limit, so the rate may go
// down by the loss of the episode, and the probes must bring it back.
func TestPolicingAwareLossEpisodesUnderUpload(t *testing.T) {
	forEachSeed(t, func(t *testing.T, seed int64) {
		const duration = 5 * time.Minute
		path := simPath{rtt: simRTT, burst: simBurst, steps: simLossEpisodes(seed, duration)}
		result := runSim(path, simTarget, true, duration, seed)
		lowest := simTarget
		for _, second := range result.seconds {
			lowest = min(lowest, second.rate)
		}
		sendRate, _, loss := result.rates(0, int(duration/time.Second))
		t.Logf("upload through loss episodes: send %.1f Mbit/s, loss %.2f%%, the rate was %.1f Mbit/s at its lowest", simMbits(sendRate), 100*loss, simMbits(lowest))
		if sendRate < 0.95*simTarget {
			t.Errorf("send rate %.1f Mbit/s is under 95 %% of the target", simMbits(sendRate))
		}
		if lowest < 0.85*simTarget {
			t.Errorf("the rate went to %.1f Mbit/s, further than the loss of an episode", simMbits(lowest))
		}
		requireNeverAboveTarget(t, result)
	})
}
