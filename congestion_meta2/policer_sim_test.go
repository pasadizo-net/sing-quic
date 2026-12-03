package congestion

import (
	"math/rand"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// A packet-level simulation of one BBR sender on a path with a rate limit in
// front of the bottleneck link. The limit is a token-bucket policer, which
// drops, or a shaper, which queues. The path model follows the one in
// hysteria/congestion/brutal_policing_test.go.

// pathStep is the state of the path from a time on.
type pathStep struct {
	from time.Duration
	// The rate limit in bytes per second. Zero is no limit.
	limit float64
	// The share of the packets lost at random.
	loss float64
	// The rate of the bottleneck link in bytes per second. Zero keeps the
	// rate it had.
	link float64
}

type simPath struct {
	// The bottleneck behind the limit.
	link  simLink
	steps []pathStep
	// The limit is a shaper with a queue of burst, not a policer with a
	// bucket of burst.
	shaper bool
	// The depth of the bucket or of the queue, as time at the limit.
	burst time.Duration
	// The random loss is behind the limit, so a packet that is lost at
	// random has taken a token first.
	lossAfterLimit bool
	// The rate of the application in bytes per second. Zero is a bulk
	// transfer.
	appRate float64
	// The application sends for appOn and then stops for appOff. Zero is no
	// stop.
	appOn, appOff time.Duration
}

// pathSecond is what happened in one second of a run.
type pathSecond struct {
	sent, delivered, lost congestion.ByteCount
	// The cap of the detector at the end of the second, or zero.
	limit Bandwidth
	// The time that the packets of the second waited at the bottleneck
	// link, all of them together.
	queued time.Duration
}

type pathResult struct {
	seconds []pathSecond
	// The verdicts of a policer in the run.
	verdicts int
	// The candidate rate of each trial in the run.
	trials []Bandwidth
}

// pathRates are the rates of a part of a run, in Mbit/s, and the share of the
// packets that were lost.
type pathRates struct {
	sent, delivered, loss float64
	// The mean time of a packet in the queue of the bottleneck link.
	queue time.Duration
	// The seconds that ended with a cap.
	capped int
}

func (r *pathResult) rates(from, to int) pathRates {
	var sent, delivered, lost congestion.ByteCount
	var queued time.Duration
	var capped int
	for _, s := range r.seconds[from:to] {
		sent += s.sent
		delivered += s.delivered
		lost += s.lost
		queued += s.queued
		if s.limit != 0 {
			capped++
		}
	}
	seconds := float64(to - from)
	rates := pathRates{
		sent:      float64(sent) * 8 / 1e6 / seconds,
		delivered: float64(delivered) * 8 / 1e6 / seconds,
		capped:    capped,
	}
	if sent != 0 {
		rates.queue = queued / time.Duration(sent/simPacketSize)
	}
	if delivered+lost != 0 {
		rates.loss = float64(lost) / float64(delivered+lost)
	}
	return rates
}

type pathPacket struct {
	number congestion.PacketNumber
	sent   monotime.Time
	due    monotime.Time
}

// runPath sends over path for d with a new sender: plain BBR, or BBR with
// the policer detection. log, if not nil, gets the verdicts of the detector.
func runPath(path simPath, detection bool, d time.Duration, seed int64, log func(format string, a ...any)) *pathResult {
	const step = 100 * time.Microsecond
	random := rand.New(rand.NewSource(seed))
	b := NewBbrSenderWithOptions(simPacketSize, SenderOptions{PolicerDetection: detection})
	b.randInt31n = random.Int31n
	rtt := &simRTTStats{}
	b.SetRTTStatsProvider(rtt)

	start := monotime.Time(time.Hour)
	now := start
	if b.policer != nil && log != nil {
		b.policer.log = func(format string, a ...any) {
			log("%6.2fs "+format, append([]any{now.Sub(start).Seconds()}, a...)...)
		}
	}
	res := &pathResult{seconds: make([]pathSecond, d/time.Second)}

	var (
		// The packets on the way, in the order they are reported.
		ackQueue, lossQueue []pathPacket
		inFlight            congestion.ByteCount
		next                congestion.PacketNumber
		linkFree            = start
		shaperFree          = start
		limit               float64
		tokens              float64
		tokensAt            = start
		appBudget           float64
		trials              int
		linkRate            = path.link.bytesPerSecond
		lastLossDue         monotime.Time
		stepIndex           = -1
		current             pathStep
	)
	for ; now < start.Add(d); now = now.Add(step) {
		elapsed := now.Sub(start)
		for stepIndex+1 < len(path.steps) && path.steps[stepIndex+1].from <= elapsed {
			stepIndex++
			current = path.steps[stepIndex]
			if current.link != 0 {
				linkRate = current.link
			}
			if current.limit != limit {
				limit = current.limit
				tokens = limit * path.burst.Seconds()
				tokensAt = now
				shaperFree = now
			}
		}
		second := &res.seconds[elapsed/time.Second]

		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		prior := inFlight
		for len(ackQueue) != 0 && ackQueue[0].due <= now {
			p := ackQueue[0]
			ackQueue = ackQueue[1:]
			acked = append(acked, congestion.AckedPacketInfo{PacketNumber: p.number, BytesAcked: simPacketSize, SentTime: p.sent})
			rtt.UpdateRTT(now.Sub(p.sent), 0)
			second.delivered += simPacketSize
		}
		for len(lossQueue) != 0 && lossQueue[0].due <= now {
			p := lossQueue[0]
			lossQueue = lossQueue[1:]
			lost = append(lost, congestion.LostPacketInfo{PacketNumber: p.number, BytesLost: simPacketSize})
			second.lost += simPacketSize
		}
		if len(acked) != 0 || len(lost) != 0 {
			inFlight -= simPacketSize * congestion.ByteCount(len(acked)+len(lost))
			b.OnCongestionEventEx(prior, now, acked, lost)
			leastUnacked := next
			if len(ackQueue) != 0 {
				leastUnacked = min(leastUnacked, ackQueue[0].number)
			}
			if len(lossQueue) != 0 {
				leastUnacked = min(leastUnacked, lossQueue[0].number)
			}
			b.OnPacketsLost(leastUnacked)
		}

		if path.appRate != 0 {
			appBudget = min(appBudget+path.appRate*step.Seconds(), path.appRate*0.01)
		}
		paused := path.appOn != 0 && elapsed%(path.appOn+path.appOff) >= path.appOn
		for b.CanSend(inFlight) {
			if t := b.TimeUntilSend(inFlight); t != 0 && t > now {
				break
			}
			if !b.HasPacingBudget(now) {
				break
			}
			if paused {
				b.OnAppLimited(inFlight)
				break
			}
			if path.appRate != 0 {
				if appBudget < float64(simPacketSize) {
					b.OnAppLimited(inFlight)
					break
				}
				appBudget -= float64(simPacketSize)
			}
			b.OnPacketSent(now, inFlight, next, simPacketSize, true)
			inFlight += simPacketSize
			second.sent += simPacketSize
			p := pathPacket{number: next, sent: now}
			next++

			randomLoss := random.Float64() < current.loss
			dropped := randomLoss && !path.lossAfterLimit
			depart := now
			if !dropped && limit != 0 {
				if path.shaper {
					wait := max(shaperFree.Sub(now), 0)
					if wait > path.burst {
						dropped = true
					} else {
						shaperFree = max(shaperFree, now).Add(time.Duration(float64(simPacketSize) / limit * float64(time.Second)))
						depart = shaperFree
					}
				} else {
					tokens = min(tokens+limit*now.Sub(tokensAt).Seconds(), limit*path.burst.Seconds())
					tokensAt = now
					if tokens < float64(simPacketSize) {
						dropped = true
					} else {
						tokens -= float64(simPacketSize)
					}
				}
			}
			if !dropped {
				wait := max(linkFree.Sub(depart), 0)
				if congestion.ByteCount(wait.Seconds()*linkRate) > path.link.queue {
					dropped = true
				} else {
					second.queued += wait
					linkFree = max(linkFree, depart).Add(time.Duration(float64(simPacketSize) / linkRate * float64(time.Second)))
					depart = linkFree
				}
			}
			if dropped || randomLoss {
				// Found lost a little after the ACK would have come.
				p.due = max(depart.Add(2*path.link.delay+10*time.Millisecond), lastLossDue)
				lastLossDue = p.due
				lossQueue = append(lossQueue, p)
			} else {
				p.due = depart.Add(2 * path.link.delay)
				ackQueue = append(ackQueue, p)
			}
		}
		if b.policer != nil && b.policer.trials != trials {
			trials = b.policer.trials
			res.trials = append(res.trials, b.policer.candidate.rate)
		}
		if b.policer != nil && (elapsed+step)%time.Second == 0 {
			second.limit = b.policer.limit.cap()
		}
	}
	if b.policer != nil {
		res.verdicts = b.policer.verdicts
	}
	return res
}
