package congestion

import (
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// The policing-aware mode of Brutal. Brutal sends at the configured rate whatever
// the path does. That is right for random loss, and wrong for a path that cannot
// carry the rate (a policer, a shaper, a smaller bottleneck): everything above the
// limit of the path is lost, and the loss compensation of Brutal then sends more.
//
// One measurement cannot tell the two apart: a send rate S with a delivered rate D
// is random loss of 1-D/S as well as a limit at D. They differ in how the loss
// answers to the send rate. Random loss takes the same share of the packets at
// every rate. A limit takes only what is above it, so the loss goes away when the
// sender goes below it. The controller therefore compares two rates:
//
//	limit = delivered(high rate) / (1 - loss(low rate))
//
// The loss at the low rate is the loss that does not depend on the rate, and the
// limit is the send rate that delivers what the high rate delivered. If the limit
// is the high rate itself, the loss is random and the rate stays. The comparison
// is made in two places:
//
//   - a test, when two periods in a row lost packets: one period at a little less
//     than the delivered rate is the low rate, the period before it the high one.
//   - a probe, while the rate is below the configured one: one period at a higher
//     rate is the high rate, the period before it the low one. The rate rises only
//     as far as the delivered rate rose with it.
//
// The rate never exceeds the configured one, and this mode has no loss
// compensation: the rate it paces at is the rate on the wire.
const (
	// A period is the unit of measurement: long enough for the loss of some
	// thousand packets to be a ratio, and for the result of a rate change to be seen.
	policingPeriodMin  = time.Second
	policingPeriodRTTs = 8
	// The acknowledgments and the losses of a period are complete this long after it.
	policingSettleRTTs = 2
	// A period with fewer reported packets says nothing (an idle connection).
	policingMinPackets = 100
	// Loss under this is not worth a test: a limit that close to the rate wastes
	// less than the test costs.
	policingLossThreshold = 0.01
	policingLossPeriods   = 2
	// The low rate of a test, as a share of the delivered rate: below any limit
	// that delivered it, with room for the queue of a shaper to drain.
	policingLowFactor = 0.95
	// A limit this close to the rate is the noise of two loss ratios.
	policingSameRate = 0.97
	// A probe counts when the limit rose by this share of the step.
	policingProbeShare = 0.5
	// A period that sent less than this share of its rate was limited by the
	// application, and says nothing about a higher rate.
	policingAppLimited = 0.9
	// The test repeats while the loss stays, since a limit can appear under random
	// loss. Each verdict of random loss doubles the wait.
	policingTestIntervalMin = 5 * time.Second
	policingTestIntervalMax = 60 * time.Second
	// A failed probe doubles the wait to the next one, and so does a probe whose
	// gain a test takes back.
	policingProbeIntervalMin = 5 * time.Second
	policingProbeIntervalMax = 30 * time.Second
	// The lowest rate, in bytes per second.
	policingMinRate = 16000
)

// The step of a probe grows with each probe that succeeds, and starts again small
// after one that fails: a failed probe loses what it sent above the limit.
var policingProbeGains = [...]float64{1.1, 1.25, 1.5, 2}

type policingState uint8

const (
	policingSteady  policingState = iota
	policingTesting               // the period at the changed rate runs
	policingWaiting               // that period ended, its reports are not complete yet
)

// A policingPhase is a stretch of time with one pacing rate, and the reports of
// the packets sent in it.
type policingPhase struct {
	rate     float64
	start    monotime.Time
	end      monotime.Time
	firstPN  congestion.PacketNumber
	hasFirst bool
	acked    congestion.ByteCount
	lost     congestion.ByteCount
	packets  int
}

func (p *policingPhase) seconds() float64 {
	return p.end.Sub(p.start).Seconds()
}

// delivered is the rate of the acknowledged bytes, in bytes per second.
func (p *policingPhase) delivered() float64 {
	return float64(p.acked) / p.seconds()
}

// sendRate is the rate of the bytes whose fate is known. It is below the pacing
// rate when the application had less to send.
func (p *policingPhase) sendRate() float64 {
	return float64(p.acked+p.lost) / p.seconds()
}

func (p *policingPhase) lossRatio() float64 {
	if p.acked+p.lost == 0 {
		return 0
	}
	return float64(p.lost) / float64(p.acked+p.lost)
}

type policingController struct {
	maxRate float64 // the configured rate, bytes per second
	rate    float64 // the rate of the steady phases
	rtt     func() time.Duration
	logf    func(format string, a ...any)

	state   policingState
	current *policingPhase
	// phases are the latest phases, the oldest first, to find the phase of a
	// reported packet number.
	phases []*policingPhase
	// previous is the steady phase that ended last, until its reports are complete.
	previous *policingPhase
	// test is the phase at the changed rate, and reference the steady phase it is
	// compared with.
	test      *policingPhase
	reference *policingPhase
	probing   bool

	lossPeriods  int
	floor        float64 // the loss ratio of the last test at its low rate
	tested       bool
	lastTest     monotime.Time
	testInterval time.Duration
	lastProbe    monotime.Time
	probeWait    time.Duration // from lastProbe to the next probe
	probeBackoff time.Duration // the wait after a probe that fails
	probeGain    int
	// raised is set from a probe that raised the rate until a test confirms the
	// higher rate or takes it back.
	raised bool
}

func newPolicingController(maxRate float64, rtt func() time.Duration, logf func(format string, a ...any)) *policingController {
	return &policingController{
		maxRate:      maxRate,
		rate:         maxRate,
		rtt:          rtt,
		logf:         logf,
		testInterval: policingTestIntervalMin,
		probeWait:    policingProbeIntervalMin,
		probeBackoff: policingProbeIntervalMin,
	}
}

// pacingRate is the rate to send at now, in bytes per second.
func (c *policingController) pacingRate() float64 {
	if c.current == nil {
		return c.rate
	}
	return c.current.rate
}

func (c *policingController) period() time.Duration {
	return max(policingPeriodMin, policingPeriodRTTs*c.rtt())
}

func (c *policingController) settle() time.Duration {
	return policingSettleRTTs * c.rtt()
}

func (c *policingController) minRate() float64 {
	return min(policingMinRate, c.maxRate)
}

func (c *policingController) open(rate float64, now monotime.Time) {
	if c.current != nil {
		c.current.end = now
	}
	c.current = &policingPhase{rate: rate, start: now}
	if len(c.phases) == cap(c.phases) && len(c.phases) > 0 {
		copy(c.phases, c.phases[1:])
		c.phases = c.phases[:len(c.phases)-1]
	}
	if c.phases == nil {
		c.phases = make([]*policingPhase, 0, 8)
	}
	c.phases = append(c.phases, c.current)
}

func (c *policingController) onPacketSent(now monotime.Time, packetNumber congestion.PacketNumber) {
	c.advance(now)
	if !c.current.hasFirst {
		c.current.firstPN = packetNumber
		c.current.hasFirst = true
	}
}

func (c *policingController) onCongestionEvent(now monotime.Time, ackedPackets []congestion.AckedPacketInfo, lostPackets []congestion.LostPacketInfo) {
	for _, packet := range ackedPackets {
		if phase := c.phaseOf(packet.PacketNumber); phase != nil {
			phase.acked += packet.BytesAcked
			phase.packets++
		}
	}
	for _, packet := range lostPackets {
		if phase := c.phaseOf(packet.PacketNumber); phase != nil {
			phase.lost += packet.BytesLost
			phase.packets++
		}
	}
	c.advance(now)
}

func (c *policingController) phaseOf(packetNumber congestion.PacketNumber) *policingPhase {
	for i := len(c.phases) - 1; i >= 0; i-- {
		if c.phases[i].hasFirst && c.phases[i].firstPN <= packetNumber {
			return c.phases[i]
		}
	}
	return nil
}

func (c *policingController) advance(now monotime.Time) {
	if c.current == nil {
		c.open(c.rate, now)
		return
	}
	switch c.state {
	case policingSteady:
		if c.previous != nil && now.Sub(c.previous.end) >= c.settle() {
			previous := c.previous
			c.previous = nil
			c.onSteadyPeriod(previous, now)
			if c.state != policingSteady {
				return
			}
		}
		if now.Sub(c.current.start) >= c.period() {
			c.previous = c.current
			c.open(c.rate, now)
		}
	case policingTesting:
		if now.Sub(c.current.start) >= c.period() {
			c.test = c.current
			// Until the verdict, stay at the lower of the two rates.
			c.open(min(c.rate, c.test.rate), now)
			c.state = policingWaiting
		}
	case policingWaiting:
		if now.Sub(c.test.end) >= c.settle() {
			if c.probing {
				c.onProbeResult(now)
			} else {
				c.onTestResult(now)
			}
			c.test = nil
			c.reference = nil
			c.lossPeriods = 0
			c.state = policingSteady
			c.open(c.rate, now)
		}
	}
}

// onSteadyPeriod looks at a complete period at the steady rate, and starts a test
// or a probe when it is time for one.
func (c *policingController) onSteadyPeriod(period *policingPhase, now monotime.Time) {
	if period.packets < policingMinPackets {
		return
	}
	loss := period.lossRatio()
	if loss >= policingLossThreshold {
		c.lossPeriods++
	} else {
		c.lossPeriods = 0
	}
	if c.lossPeriods >= policingLossPeriods &&
		(!c.tested || now.Sub(c.lastTest) >= c.testInterval || loss > 2*c.floor+2*policingLossThreshold) {
		c.start(period, max(c.minRate(), policingLowFactor*period.delivered()), false, now)
		return
	}
	if c.rate < c.maxRate && now.Sub(c.lastProbe) >= c.probeWait &&
		period.sendRate() >= policingAppLimited*c.rate {
		c.start(period, min(c.maxRate, c.rate*policingProbeGains[c.probeGain]), true, now)
	}
}

func (c *policingController) start(reference *policingPhase, rate float64, probing bool, now monotime.Time) {
	c.reference = reference
	c.probing = probing
	c.previous = nil
	c.state = policingTesting
	c.open(rate, now)
}

// onTestResult compares the period at the low rate with the lossy period before it.
func (c *policingController) onTestResult(now monotime.Time) {
	c.tested = true
	c.lastTest = now
	low, high := c.test, c.reference
	lowLoss := low.lossRatio()
	if low.packets < policingMinPackets || lowLoss >= 0.99 {
		return
	}
	c.floor = lowLoss
	limit := high.delivered() / (1 - lowLoss)
	if limit >= policingSameRate*high.sendRate() {
		// The low rate lost the same share: the loss does not depend on the rate.
		c.testInterval = min(2*c.testInterval, policingTestIntervalMax)
		if c.raised {
			c.raised = false
			c.probeBackoff = policingProbeIntervalMin
		}
		c.log("loss %.1f%% at %.0f B/s, %.1f%% at %.0f B/s: random loss, the rate stays %.0f B/s",
			100*high.lossRatio(), high.sendRate(), 100*lowLoss, low.sendRate(), c.rate)
		return
	}
	c.testInterval = policingTestIntervalMin
	limit = max(limit, c.minRate())
	if limit >= c.rate {
		return
	}
	c.log("loss %.1f%% at %.0f B/s, %.1f%% at %.0f B/s: the path is limited, the rate goes from %.0f to %.0f B/s",
		100*high.lossRatio(), high.sendRate(), 100*lowLoss, low.sendRate(), c.rate, limit)
	c.rate = limit
	c.lastProbe = now
	c.probeGain = 0
	if c.raised {
		// The path gave the last probe more than it carries for long (the burst
		// of a policer): that probe failed after all.
		c.raised = false
		c.probeBackoff = min(2*c.probeBackoff, policingProbeIntervalMax)
	} else {
		c.probeBackoff = policingProbeIntervalMin
	}
	c.probeWait = c.probeBackoff
}

// onProbeResult compares the period at the higher rate with the steady period before it.
func (c *policingController) onProbeResult(now monotime.Time) {
	c.lastProbe = now
	low, high := c.reference, c.test
	lowLoss := low.lossRatio()
	if high.packets < policingMinPackets || lowLoss >= 0.99 ||
		high.sendRate() < c.rate+policingProbeShare*(high.rate-c.rate) {
		// The application did not use the higher rate.
		return
	}
	limit := min(high.delivered()/(1-lowLoss), high.rate)
	if limit < c.rate+policingProbeShare*(high.rate-c.rate) {
		c.probeBackoff = min(2*c.probeBackoff, policingProbeIntervalMax)
		c.probeWait = c.probeBackoff
		c.probeGain = 0
		c.log("probe at %.0f B/s delivered %.0f B/s: the rate stays %.0f B/s", high.rate, high.delivered(), c.rate)
		return
	}
	if limit >= policingSameRate*high.rate {
		limit = high.rate
	}
	c.log("probe at %.0f B/s delivered %.0f B/s: the rate goes from %.0f to %.0f B/s", high.rate, high.delivered(), c.rate, limit)
	c.rate = limit
	c.probeGain = min(c.probeGain+1, len(policingProbeGains)-1)
	// Probe again as soon as there is a steady period to compare with. What the
	// tests said about the loss was for the lower rate, so a test may follow at once.
	c.probeWait = 0
	c.raised = true
	c.tested = false
	c.testInterval = policingTestIntervalMin
	if c.rate >= c.maxRate {
		c.probeBackoff = policingProbeIntervalMin
		c.probeGain = 0
	}
}

func (c *policingController) log(format string, a ...any) {
	if c.logf != nil {
		c.logf(format, a...)
	}
}
