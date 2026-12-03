package congestion

import (
	"math"
	"slices"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// Policer detection for BBR, after R-TCP (Zhu, Liu, Guo and Lee, "R-TCP: A
// Framework to Optimize TCP Performance Over Rate-Limiting Networks", NSDI
// 2026).
//
// A token-bucket policer passes a burst of B bytes and then R bytes per
// second, and drops the rest. This BBR does not see it. Its bandwidth is the
// best delivery rate of ten rounds, so a burst that the bucket passed is the
// rate it sends at for the next ten rounds, and all of it above R is lost.
//
// The detector models the path as R-TCP does, with a rate R and a depth B,
// and holds the pacing rate at R. Only the pacing rate changes: the
// bandwidth filter, the gain cycle and the congestion window stay as they
// are.
//
// The fit is simpler than the one of R-TCP, and the decision is different.
// R-TCP fits a line to the whole transfer, and wants 20 % loss in seven
// rounds and a rate under 60 % of the rate before the loss. The line this is
// made for loses 3 to 6 % of the packets at random at any rate, and its
// policer passed 60 to 70 % of the rate. So the detector asks the question
// that separates the two kinds of loss: does the loss follow the send rate?
// Random loss takes the same share at every rate. A policer takes what is
// above R and nothing below it. A verdict needs four steps:
//
//  1. Trigger. The last policerTriggerRounds rounds lost
//     policerLossThreshold of their packets or more, with no queue on the
//     path, no pause in sending and no growth of the bandwidth. The gain
//     cycle sent one of these rounds slower than the others, and that round
//     lost less. While a policer drops packets its bucket is empty and the
//     delivery rate is R, so R is the delivery rate of the rounds that lost
//     packets. B is the most that any stretch of the rounds before
//     delivered above R.
//  2. Trial. The sender paces at policerTrialGain x R. The loss must fall by
//     policerTrialDrop or more.
//  3. Proof. The sender paces at policerProbeGain x the cap. The loss must
//     come back, for policerProbeRounds rounds in a row and without a queue,
//     and the delivery rate must not rise with the send rate. The delivery
//     rate of these rounds is R again, measured this time with a bucket that
//     is known to be empty.
//  4. Second trial, at policerTrialGain x this R. The loss must go again.
//     The loss that stays is the random loss p, and the cap is R / (1 - p):
//     the send rate that delivers R.
//
// Steady random loss fails step 1 or step 2. A burst of random loss that
// ends during the trial fails step 3, and one that begins during the proof
// fails step 4. A bottleneck that queues before it drops fails step 1 or
// step 3: BBR handles that one alone.
//
// After a verdict the sender holds the cap. After policerProbeInterval
// rounds it measures p again, with a trial under R, and then repeats step 3
// as a probe. A probe that meets the loss again keeps the limit and doubles
// the interval. A probe that does not meet it, or that meets a queue,
// removes the cap, and the detector starts again from step 1. So does a
// queue that stands under the cap.
//
// The cap is a ceiling, as in R-TCP, with one addition. In the cruise phases
// of the gain cycle BBR paces at its bandwidth, which is the delivery rate.
// With random loss that is under the send rate that the policer passes, so
// the sender paces at the cap in these phases too, while no queue stands on
// the path. The 0.75 phase stays.
//
// The bucket fills while the sender is under R: in the 0.75 phase of the
// gain cycle, in PROBE_RTT, when the application has nothing to send. The
// detector counts these tokens (never more than B), as R-TCP does between
// two transfers. A probe that meets no loss ends only when the sender has
// used the tokens up, so a deep bucket does not look like a policer that is
// gone.
//
// While the cap holds, the trigger still runs, with the random loss added to
// its threshold. A candidate that passes steps 2 to 4 then gives a lower
// cap. A trial that fails changes nothing: only the trial before a probe
// sets p, because a burst of loss says nothing about the loss after it.
const (
	// The trigger: the loss of the last rounds, which are one gain cycle.
	// R-TCP uses 20 % over seven rounds. On the line of this sender, BBR at
	// a policer lost 14 % of a bulk transfer, and random loss is 3 to 6 %.
	// A threshold between the two starts no trial on the random loss, and a
	// burst of random loss that reaches it fails the trial or the proof.
	policerTriggerRounds = 8
	policerLossThreshold = 0.08
	// A round with fewer reported packets says nothing.
	policerMinRoundPackets = 50
	// A round says nothing either when the sender stopped in it, or in the
	// round before, for more than one part in policerIdleShare of the minimum
	// RTT and more than policerIdleMin. Its packets met a bucket with tokens
	// in it, and its delivery rate counts the pause.
	policerIdleShare = 8
	policerIdleMin   = 5 * time.Millisecond
	// The gain cycle gives the rounds of the trigger different send rates.
	// When the slowest round was sent this much slower than the fastest, it
	// must also have lost less than the other rounds: by policerTrialDrop and
	// by policerSpreadNoise standard deviations. If it did not, the loss does
	// not follow the send rate, and there is no trial.
	policerSpread      = 1.1
	policerSpreadNoise = 3
	// The loss must fall by this much in the trial. It is a small step: BBR
	// at a policer loses some 10 %, of which 5 % can be random, and the
	// trial counts some thousand packets. The proof is the strict test.
	policerTrialDrop = 0.025
	// A round of a probe that loses this much above the random loss has met
	// the policer. At policerProbeGain a policer takes 17 %.
	policerLossDrop = 0.05
	// The most random loss that the cap makes up for. The cap is at most
	// R / (1 - policerMaxBaseLoss), which is under the rate of a probe. More
	// loss than this in a trial is no base for a verdict.
	policerMaxBaseLoss = 0.15
	// The trigger does not fire while the bandwidth of BBR grows by more
	// than this in its rounds: the sender is still finding the rate, and a
	// trial would hold it back. A proof fails when its delivery rate is
	// above the rate of the trigger by more than this.
	policerGrowth = 1.03
	// The trial rate as a share of R: under the policer, and close enough to
	// it that the bucket gains little during the trial.
	policerTrialGain   = 0.95
	policerTrialRounds = 4
	// The probe, as in R-TCP: 20 % above the cap, and three rounds for a
	// result.
	policerProbeGain   = 1.2
	policerProbeRounds = 3
	// A round of a probe must send this much above the cap to show that the
	// policer is gone. Less means that the application or the congestion
	// window held the sender back.
	policerProbeMinGain = 1.1
	// The rounds between two probes. R-TCP uses 20 always.
	policerProbeInterval    = 20
	policerMaxProbeInterval = 160
	// A rate this close to the last one is the same policer. A probe
	// lowers the rate of the limit by this share at most.
	policerSameRate = 0.1
	// In the cruise phases the sender paces at the cap, not under it, when
	// the bandwidth of BBR is at least this share of R.
	policerCruiseShare = 0.85
	// The rounds without a new trial after a verdict of random loss. Each
	// such verdict in a row doubles them.
	policerCooldown    = 16
	policerMaxCooldown = 256
	// A queue stands on the path when the least RTT of a round is above the
	// minimum RTT by more than one part in policerQueueShare, and by more
	// than policerQueueMin.
	policerQueueShare = 8
	policerQueueMin   = 5 * time.Millisecond
	// The bucket is not taken to hold more than this much time at R, so
	// that a probe of a policer that is gone ends soon. A deeper bucket
	// costs a wrong "cleared" and a new verdict now and then.
	policerMaxCredit = time.Second
	// A trial or a probe that gets no result in this many rounds is given up
	// (an idle connection, PROBE_RTT, a deep bucket).
	policerPhaseMaxRounds = 32
	// The rounds the detector remembers, to estimate the depth.
	policerHistoryRounds = 24
)

type policerState uint8

const (
	// No cap. The detector watches the loss of each round.
	policerMonitor policerState = iota
	// The sender paces under the candidate rate, to see the loss fall.
	policerTrial
	// The sender paces above a cap, to see the loss come back.
	policerProbe
	// The cap is in force.
	policerHold
)

func (s policerState) String() string {
	switch s {
	case policerTrial:
		return "trial"
	case policerProbe:
		return "probe"
	case policerHold:
		return "hold"
	default:
		return "monitor"
	}
}

// policerLimit is the model of a policer.
type policerLimit struct {
	// The delivery rate under the policer.
	rate Bandwidth
	// The burst seen before the policer took hold. It is a lower bound: the
	// sender sees only the tokens it used.
	depth congestion.ByteCount
	// The share of the packets lost at random, at any rate.
	baseLoss float64
}

// cap is the send rate that delivers l.rate.
func (l policerLimit) cap() Bandwidth {
	return Bandwidth(float64(l.rate) / (1 - min(l.baseLoss, policerMaxBaseLoss)))
}

// policerPoint is the state of the connection at the start of a round.
type policerPoint struct {
	time  monotime.Time
	sent  congestion.ByteCount
	acked congestion.ByteCount
	lost  congestion.ByteCount
	// The bandwidth estimate of BBR.
	bandwidth Bandwidth
}

// rateSince is the delivery rate from p to now.
func (p policerPoint) rateSince(now policerPoint) Bandwidth {
	if now.time <= p.time {
		return 0
	}
	return BandwidthFromDelta(now.acked-p.acked, now.time.Sub(p.time))
}

type policerDetector struct {
	// log, if not nil, reports the verdicts.
	log   func(format string, a ...any)
	state policerState

	// The start of the last rounds, the newest at numPoints-1.
	points    [policerHistoryRounds + 1]policerPoint
	numPoints int
	// The rounds in a row that the trigger can use.
	usableRounds int
	// The least RTT sample of the current round.
	roundMinRTT time.Duration
	// The last round had a queue on the path.
	queued bool
	// The rounds in a row, under a cap, with a queue and without the loss of
	// a policer.
	holdQueued int
	// The time of the last packet sent, and the rounds that a pause in
	// sending still spoils.
	lastSent   monotime.Time
	idleRounds int
	// The limit in force. Its rate is zero when there is none.
	limit policerLimit
	// The limit that a trial and its proof test.
	candidate policerLimit
	// The trigger of the trial: its loss, the packets that the loss was
	// counted over, and the number of the point at which it fired.
	triggerLoss    float64
	triggerPackets float64
	triggerPoint   int
	// The limit that was removed last.
	last policerLimit
	// A probe without loss removed it: in which round, and with which probe
	// interval.
	cleared         bool
	clearedAt       roundTripCount
	clearedInterval roundTripCount

	// The tokens that the bucket has gained since it was last seen empty,
	// in bytes of the delivery rate.
	credit float64

	// A trial or a probe: the last packet sent before it, and what was
	// reported of the packets sent in it, in this round and in the usable
	// rounds before.
	phaseStart  congestion.PacketNumber
	phaseRounds int
	phaseWait   int
	phaseAcked  congestion.ByteCount
	phaseLost   congestion.ByteCount
	roundAcked  congestion.ByteCount
	roundLost   congestion.ByteCount
	// The rounds in a row of a probe that lost packets as a policer makes
	// it, their delivery rates, the rounds in a row with a queue, and the
	// rounds in a row above the cap that did not lose them with the bucket
	// empty.
	lossyRounds  int
	lossyRates   [policerProbeRounds]Bandwidth
	queuedRounds int
	clearRounds  int
	// The probe is the proof of a candidate, not the probe of the limit in
	// force.
	proving bool
	// The trial is the second one of its candidate, after the proof.
	confirming bool
	// The trial measures the random loss under the limit in force. It is
	// not the trial of a candidate.
	measuring bool

	// The cap changed the pacing rate since the last probe.
	capBound      bool
	nextProbe     roundTripCount
	probeInterval roundTripCount

	cooldown      roundTripCount
	cooldownUntil roundTripCount

	// The verdicts of a policer and the trials of a candidate, for the
	// tests.
	verdicts int
	trials   int
}

func newPolicerDetector(log func(format string, a ...any)) *policerDetector {
	return &policerDetector{log: log}
}

func (d *policerDetector) logf(format string, a ...any) {
	if d.log != nil {
		d.log("Policer: "+format, a...)
	}
}

// pacingRate applies the limit to the pacing rate that BBR asks for.
func (d *policerDetector) pacingRate(b *bbrSender, rate Bandwidth) Bandwidth {
	switch d.state {
	case policerTrial:
		return min(rate, Bandwidth(policerTrialGain*float64(d.candidate.rate)))
	case policerProbe:
		// The probe does not wait for the gain cycle: its rate must be
		// above the cap for all of its rounds.
		return Bandwidth(policerProbeGain * float64(d.probed().cap()))
	case policerHold:
		limit := d.limit.cap()
		if rate > limit {
			d.capBound = true
			return limit
		}
		// With random loss the bandwidth of BBR is the delivery rate, which
		// is under the send rate that the policer passes. Cruise at the
		// cap, as long as BBR agrees that the path carries about R and no
		// queue says that something else is the bottleneck now.
		if b.mode == bbrModeProbeBw && b.pacingGain >= 1 && !d.queued &&
			float64(b.bandwidthEstimate()) >= policerCruiseShare*float64(d.limit.rate) {
			d.capBound = true
			return limit
		}
	}
	return rate
}

// probed is the limit that the current trial or probe tests.
func (d *policerDetector) probed() policerLimit {
	if d.proving || d.state == policerTrial {
		return d.candidate
	}
	return d.limit
}

// point returns the start of the round that began rounds rounds before the
// current one.
func (d *policerDetector) point(rounds int) policerPoint {
	return d.points[(d.numPoints-1-rounds)%len(d.points)]
}

func lossRatio(acked, lost congestion.ByteCount) float64 {
	if acked+lost == 0 {
		return 0
	}
	return float64(lost) / float64(acked+lost)
}

// lossNoise is the standard deviation of the difference of two loss ratios
// that were counted over a and b packets of a path that loses loss.
func lossNoise(loss, a, b float64) float64 {
	if a <= 0 || b <= 0 {
		return 1
	}
	return math.Sqrt(loss * (1 - loss) * (1/a + 1/b))
}

// onPacketSent looks for a pause in sending.
func (d *policerDetector) onPacketSent(b *bbrSender, now monotime.Time) {
	if d.lastSent != 0 {
		minRTT := b.getMinRtt()
		if now.Sub(d.lastSent) > max(minRTT/policerIdleShare, policerIdleMin) {
			// The packets before the pause are reported in the round in
			// which the sender goes on, or in the one after it.
			d.idleRounds = 2
		}
	}
	d.lastSent = now
}

func (d *policerDetector) onCongestionEvent(
	b *bbrSender,
	now monotime.Time,
	ackedPackets []congestion.AckedPacketInfo,
	lostPackets []congestion.LostPacketInfo,
	isRoundStart bool,
) {
	if d.state == policerTrial || d.state == policerProbe {
		for _, p := range ackedPackets {
			if p.PacketNumber > d.phaseStart {
				d.roundAcked += p.BytesAcked
			}
		}
		for _, p := range lostPackets {
			if p.PacketNumber > d.phaseStart {
				d.roundLost += p.BytesLost
			}
		}
	}
	if rtt := b.rttStats.LatestRTT(); rtt != 0 && (d.roundMinRTT == 0 || rtt < d.roundMinRTT) {
		d.roundMinRTT = rtt
	}
	if !isRoundStart {
		return
	}
	// A round is usable when BBR sent at its own pace for all of it, without
	// a pause. STARTUP counts, because an application that sends a little
	// more than the policer passes keeps BBR there for good. The trigger
	// also wants no queue on the path: a policer drops and does not delay.
	minRTT := b.getMinRtt()
	d.queued = d.roundMinRTT > minRTT+max(minRTT/policerQueueShare, policerQueueMin)
	d.roundMinRTT = 0
	usable := (b.mode == bbrModeProbeBw || b.mode == bbrModeStartup) && d.idleRounds == 0
	d.idleRounds = max(d.idleRounds-1, 0)
	current := policerPoint{
		time:      now,
		sent:      b.sampler.TotalBytesSent(),
		acked:     b.sampler.TotalBytesAcked(),
		lost:      b.sampler.TotalBytesLost(),
		bandwidth: b.bandwidthEstimate(),
	}
	d.points[d.numPoints%len(d.points)] = current
	d.numPoints++
	if d.numPoints < 2 {
		return
	}
	last := d.point(1)

	if d.state != policerMonitor {
		// The tokens that the round left in the bucket, or took from it.
		limit := d.probed()
		allowed := float64(limit.rate) / float64(BytesPerSecond) * current.time.Sub(last.time).Seconds()
		d.credit += allowed - float64(current.acked-last.acked)
		d.credit = max(0, min(d.credit, float64(limit.depth), float64(limit.rate)/float64(BytesPerSecond)*policerMaxCredit.Seconds()))
	}

	switch d.state {
	case policerMonitor, policerHold:
		d.watch(b, current, last, usable)
	case policerTrial:
		d.trialRound(b, usable)
	case policerProbe:
		d.probeRound(b, current, last, usable)
	}
}

// watch looks at the round that ended, and starts a trial or a probe.
func (d *policerDetector) watch(b *bbrSender, current, last policerPoint, usable bool) {
	acked, lost := current.acked-last.acked, current.lost-last.lost
	if usable && !d.queued && acked+lost >= policerMinRoundPackets*b.maxDatagramSize {
		d.usableRounds++
	} else {
		d.usableRounds = 0
	}

	if d.state == policerHold {
		// A queue that stands under the cap, without the loss of a
		// policer, is a bottleneck under the rate of the policer. BBR
		// handles that one alone.
		if d.queued && lossRatio(acked, lost) < d.limit.baseLoss+policerLossDrop {
			d.holdQueued++
		} else {
			d.holdQueued = 0
		}
		if d.holdQueued >= policerTriggerRounds {
			d.logf("cleared: a queue under %s", formatMbps(d.limit.cap()))
			d.remove()
			d.resume(b)
			return
		}
	}

	if d.usableRounds >= policerTriggerRounds && b.roundTripCount >= d.cooldownUntil {
		threshold := policerLossThreshold
		if d.state == policerHold {
			threshold = max(threshold, d.limit.baseLoss+policerLossDrop)
		}
		start := d.point(policerTriggerRounds)
		acked, lost := current.acked-start.acked, current.lost-start.lost
		loss := lossRatio(acked, lost)
		growing := float64(current.bandwidth) > policerGrowth*float64(start.bandwidth)
		if loss >= threshold && !growing && d.lossFollowsRate(b) && d.startTrial(b, current, loss, threshold) {
			d.triggerPackets = float64(acked+lost) / float64(b.maxDatagramSize)
			return
		}
	}
	if d.state == policerHold && b.roundTripCount >= d.nextProbe {
		if !d.capBound {
			// BBR stayed under the cap: there is nothing to probe.
			d.nextProbe = b.roundTripCount + d.probeInterval
			return
		}
		// Measure the random loss under the limit first. It can have
		// changed, and the cap and the probe are made from it.
		d.candidate = d.limit
		d.measuring = true
		d.startPhase(b, policerTrial)
	}
}

func (d *policerDetector) startPhase(b *bbrSender, state policerState) {
	d.state = state
	d.phaseStart = b.lastSentPacket
	d.phaseRounds, d.phaseWait = 0, 0
	d.phaseAcked, d.phaseLost = 0, 0
	d.roundAcked, d.roundLost = 0, 0
	d.lossyRounds, d.queuedRounds, d.clearRounds = 0, 0, 0
}

// lossFollowsRate looks at the rounds of the trigger for what a trial would
// show. The packets that a round reports were sent in the round before it.
// It returns false when the rounds had different send rates and the slowest
// one lost as much as the others: that is random loss. With one send rate
// for all rounds, as in STARTUP, only a trial can tell.
func (d *policerDetector) lossFollowsRate(b *bbrSender) bool {
	if d.numPoints < policerTriggerRounds+2 {
		return true
	}
	var (
		slowest, fastest      Bandwidth
		slowAcked, slowLost   congestion.ByteCount
		otherAcked, otherLost congestion.ByteCount
	)
	for rounds := 0; rounds < policerTriggerRounds; rounds++ {
		before, from, to := d.point(rounds+2), d.point(rounds+1), d.point(rounds)
		sent := BandwidthFromDelta(from.sent-before.sent, max(from.time.Sub(before.time), 1))
		acked, lost := to.acked-from.acked, to.lost-from.lost
		fastest = max(fastest, sent)
		if rounds == 0 || sent < slowest {
			otherAcked, otherLost = otherAcked+slowAcked, otherLost+slowLost
			slowest, slowAcked, slowLost = sent, acked, lost
		} else {
			otherAcked, otherLost = otherAcked+acked, otherLost+lost
		}
	}
	if float64(fastest) < policerSpread*float64(slowest) {
		return true
	}
	loss := lossRatio(otherAcked, otherLost)
	packets := float64(b.maxDatagramSize)
	noise := lossNoise(loss, float64(slowAcked+slowLost)/packets, float64(otherAcked+otherLost)/packets)
	return lossRatio(slowAcked, slowLost) <= loss-max(policerTrialDrop, policerSpreadNoise*noise)
}

// startTrial fits the model to the rounds of the trigger and to the rounds
// before them, and starts the trial of it.
func (d *policerDetector) startTrial(b *bbrSender, current policerPoint, loss, threshold float64) bool {
	// The rate is the delivery rate of the rounds that lost packets: the
	// median, since a round that still had tokens is faster, and a round in
	// which the congestion window held the sender back is slower.
	rates := make([]Bandwidth, 0, policerTriggerRounds)
	for rounds := 0; rounds < policerTriggerRounds; rounds++ {
		from, to := d.point(rounds+1), d.point(rounds)
		if lossRatio(to.acked-from.acked, to.lost-from.lost) >= threshold {
			rates = append(rates, from.rateSince(to))
		}
	}
	if len(rates) == 0 {
		return false
	}
	slices.Sort(rates)
	rate := rates[len(rates)/2]
	if rate == 0 {
		return false
	}
	d.candidate = policerLimit{rate: rate}
	d.triggerPoint = d.numPoints - 1
	d.candidate.depth = d.depth(rate)
	d.triggerLoss = loss
	// The bucket is empty: the policer drops.
	d.credit = 0
	d.confirming = false
	d.measuring = false
	d.trials++
	d.startPhase(b, policerTrial)
	d.logf("%.1f%% loss in %d rounds, trial under %s", 100*loss, policerTriggerRounds, formatMbps(rate))
	return true
}

// depth is the least bucket that explains the rounds before the trigger: the
// most that any stretch of them, up to the trigger, delivered above rate.
func (d *policerDetector) depth(rate Bandwidth) congestion.ByteCount {
	since := d.numPoints - 1 - d.triggerPoint
	if since+1 >= min(d.numPoints, len(d.points)) {
		// The rounds before the trigger are forgotten.
		return d.candidate.depth
	}
	trigger := d.point(since)
	var depth congestion.ByteCount
	for rounds := since + 1; rounds < min(d.numPoints, len(d.points)); rounds++ {
		p := d.point(rounds)
		allowed := congestion.ByteCount(float64(rate) / float64(BytesPerSecond) * trigger.time.Sub(p.time).Seconds())
		depth = max(depth, trigger.acked-p.acked-allowed)
	}
	return depth
}

// watchable says that a limit leaves rounds large enough to count. A cap
// under that could not be seen again, and so could not be removed.
func (d *policerDetector) watchable(b *bbrSender, limit policerLimit) bool {
	round := policerTrialGain * float64(limit.rate) / float64(BytesPerSecond) * b.getMinRtt().Seconds()
	return round >= float64(policerMinRoundPackets*b.maxDatagramSize)
}

// endPhaseRound closes a round of a trial or a probe. It returns the loss of
// the round, and false when the round had too few packets to count. It ends
// a phase that gets no result.
func (d *policerDetector) endPhaseRound(b *bbrSender, usable bool) (float64, bool) {
	d.phaseWait++
	acked, lost := d.roundAcked, d.roundLost
	d.roundAcked, d.roundLost = 0, 0
	if usable && acked+lost >= policerMinRoundPackets*b.maxDatagramSize {
		d.phaseAcked += acked
		d.phaseLost += lost
		d.phaseRounds++
		return lossRatio(acked, lost), true
	}
	d.lossyRounds, d.queuedRounds, d.clearRounds = 0, 0, 0
	if d.phaseWait >= policerPhaseMaxRounds {
		d.giveUp(b)
	}
	return 0, false
}

// resume goes back to the limit in force, or to no limit.
func (d *policerDetector) resume(b *bbrSender) {
	d.usableRounds = 0
	d.proving = false
	d.measuring = false
	d.confirming = false
	if d.limit.rate == 0 {
		d.state = policerMonitor
		return
	}
	d.state = policerHold
	d.capBound = false
	d.holdQueued = 0
	d.nextProbe = b.roundTripCount + d.probeInterval
}

// remove takes the limit in force away.
func (d *policerDetector) remove() {
	d.last = d.limit
	d.limit = policerLimit{}
	d.cleared = false
}

// backOff delays the next trial after a verdict of random loss.
func (d *policerDetector) backOff(b *bbrSender) {
	d.cooldown = min(max(2*d.cooldown, policerCooldown), policerMaxCooldown)
	d.cooldownUntil = b.roundTripCount + d.cooldown
}

func (d *policerDetector) trialRound(b *bbrSender, usable bool) {
	if _, ok := d.endPhaseRound(b, usable); !ok || d.phaseRounds < policerTrialRounds {
		return
	}
	loss := lossRatio(d.phaseAcked, d.phaseLost)
	packets := float64(d.phaseAcked+d.phaseLost) / float64(b.maxDatagramSize)
	switch {
	case d.measuring:
		d.measured(b, loss)
		return
	case d.confirming:
		d.confirmed(b, loss, packets)
		return
	}
	// The loss must fall with the rate, by more than the noise of the two
	// counts. More random loss than the cap can make up for is no base for
	// a limit.
	drop := max(policerTrialDrop, 2*lossNoise(d.triggerLoss, d.triggerPackets, packets))
	if loss <= d.triggerLoss-drop && loss <= policerMaxBaseLoss {
		// Prove it: the loss must come back above the cap.
		d.candidate.baseLoss = loss
		d.proving = true
		d.startPhase(b, policerProbe)
		return
	}
	// The loss does not follow the rate: it is random. A limit in force
	// stays as it is. A burst of loss says nothing about the loss after it,
	// so the next probe comes soon and measures the random loss again.
	d.backOff(b)
	d.probeInterval = policerProbeInterval
	d.logf("not policed: %.1f%% loss stays under %s", 100*loss, formatMbps(d.candidate.rate))
	d.resume(b)
}

// confirmed closes the second trial of a candidate, under the rate that the
// proof found. The loss must be gone again: a burst of random loss that came
// in the proof is still there, or was not there in the first trial. This
// loss is the random loss, since the trial was under the policer for
// certain.
func (d *policerDetector) confirmed(b *bbrSender, loss, packets float64) {
	d.confirming = false
	rise := max(policerTrialDrop, 2*lossNoise(loss, packets, packets))
	if loss > d.candidate.baseLoss+rise || loss > policerMaxBaseLoss {
		if d.limit.rate == 0 {
			d.backOff(b)
		}
		d.logf("not policed: %.1f%% loss stays under %s after the proof", 100*loss, formatMbps(d.candidate.rate))
		d.resume(b)
		return
	}
	d.candidate.baseLoss = loss
	d.probeInterval = policerProbeInterval
	if sameRate(d.candidate.rate, d.limit.rate) {
		d.candidate.depth = max(d.candidate.depth, d.limit.depth)
	}
	if sameRate(d.candidate.rate, d.last.rate) {
		d.candidate.depth = max(d.candidate.depth, d.last.depth)
		if d.cleared && b.roundTripCount-d.clearedAt <= policerMaxProbeInterval {
			// The policer was not gone: the probe that removed the limit
			// ended while the bucket still had tokens. The bucket is
			// deeper than the depth says, by an amount that the sender
			// cannot see. Take the most, and let the next probe wait.
			d.candidate.depth = congestion.ByteCount(float64(d.candidate.rate) / float64(BytesPerSecond) * policerMaxCredit.Seconds())
			d.probeInterval = min(2*d.clearedInterval, policerMaxProbeInterval)
		}
	}
	d.limit = d.candidate
	d.cleared = false
	d.cooldown = 0
	d.verdicts++
	d.logf("policed: rate %s, depth %d bytes, random loss %.1f%%, cap %s",
		formatMbps(d.limit.rate), d.limit.depth, 100*d.limit.baseLoss, formatMbps(d.limit.cap()))
	d.resume(b)
}

// measured takes the loss of a trial under the limit in force as the random
// loss, and goes on to the probe.
func (d *policerDetector) measured(b *bbrSender, loss float64) {
	base := min(loss, policerMaxBaseLoss)
	moved := math.Abs(base-d.limit.baseLoss) > policerTrialDrop
	d.limit.baseLoss = base
	if moved || loss > policerMaxBaseLoss {
		// The random loss is not steady: look again soon.
		d.probeInterval = policerProbeInterval
		d.logf("random loss is now %.1f%%, cap %s", 100*loss, formatMbps(d.limit.cap()))
	}
	if loss > policerMaxBaseLoss {
		// A probe could not tell the loss of a policer from this loss.
		d.resume(b)
		return
	}
	d.measuring = false
	d.startPhase(b, policerProbe)
}

func (d *policerDetector) probeRound(b *bbrSender, current, last policerPoint, usable bool) {
	loss, ok := d.endPhaseRound(b, usable)
	if !ok {
		return
	}
	probed := d.probed()
	switch {
	case d.queued:
		// A queue above the cap is a bottleneck, with loss or without it.
		d.lossyRounds, d.clearRounds = 0, 0
		d.queuedRounds++
		if d.queuedRounds >= policerProbeRounds {
			d.probeMetNoPolicer(b, true)
			return
		}
	case loss >= probed.baseLoss+policerLossDrop:
		d.queuedRounds, d.clearRounds = 0, 0
		d.lossyRates[d.lossyRounds] = last.rateSince(current)
		d.lossyRounds++
		if d.lossyRounds >= policerProbeRounds {
			// The slowest: a round that began with tokens in the bucket
			// is faster than R.
			d.probeMetLimit(b, slices.Min(d.lossyRates[:]))
			return
		}
	default:
		d.lossyRounds, d.queuedRounds = 0, 0
		// A round without the loss says that no policer is there only when
		// the sender was above the cap, and the bucket had nothing left to
		// give.
		sent := BandwidthFromDelta(current.sent-last.sent, max(current.time.Sub(last.time), 1))
		if d.credit == 0 && float64(sent) >= policerProbeMinGain*float64(probed.cap()) {
			d.clearRounds++
		} else {
			d.clearRounds = 0
		}
		if d.clearRounds >= policerProbeRounds {
			d.probeMetNoPolicer(b, false)
			return
		}
	}
	if d.phaseWait >= policerPhaseMaxRounds {
		d.giveUp(b)
	}
}

// giveUp ends a trial or a probe that got no result, and goes back to what
// held before. A limit in force is probed again soon.
func (d *policerDetector) giveUp(b *bbrSender) {
	d.logf("%s: no result in %d rounds", d.state, d.phaseWait)
	if d.limit.rate == 0 {
		d.backOff(b)
	}
	d.resume(b)
	d.nextProbe = b.roundTripCount + policerProbeInterval
}

// probeMetLimit closes a probe that lost packets as a policer makes it. rate
// is the delivery rate of its last rounds, when the bucket was empty.
func (d *policerDetector) probeMetLimit(b *bbrSender, rate Bandwidth) {
	d.credit = 0
	if !d.proving {
		// A probe is above the limit, so it cannot show a rate far under
		// it. A much lower rate is for the trigger to find, at once.
		if floor := Bandwidth((1 - policerSameRate) * float64(d.limit.rate)); rate < floor {
			rate = floor
			d.cooldown, d.cooldownUntil = 0, 0
			d.probeInterval = policerProbeInterval
		} else if sameRate(rate, d.limit.rate) {
			d.probeInterval = min(2*d.probeInterval, policerMaxProbeInterval)
		} else {
			d.probeInterval = policerProbeInterval
		}
		d.limit.rate = rate
		if !d.watchable(b, d.limit) {
			d.logf("cleared: %s is too low a rate to watch", formatMbps(rate))
			d.remove()
		} else {
			d.logf("probe: the limit holds, rate %s, cap %s, next probe in %d rounds",
				formatMbps(rate), formatMbps(d.limit.cap()), d.probeInterval)
		}
		d.resume(b)
		return
	}
	refused := ""
	switch {
	case float64(rate) > policerGrowth*float64(d.candidate.rate):
		// A policer does not deliver more when the sender sends more.
		refused = "the delivery rate rose to %s with the send rate"
	case !d.watchable(b, policerLimit{rate: rate}):
		refused = "%s is too low a rate to watch"
	}
	if refused != "" {
		if d.limit.rate == 0 {
			d.backOff(b)
		}
		d.logf("not policed: "+refused, formatMbps(rate))
		d.resume(b)
		return
	}
	// The loss came back above the cap. Go under the rate once more, to
	// see it go again.
	d.candidate.rate = rate
	d.candidate.depth = d.depth(rate)
	d.proving = false
	d.confirming = true
	d.startPhase(b, policerTrial)
}

// probeMetNoPolicer closes a probe that did not meet a policer: it lost no
// more than the random loss, or it met a queue. A queue is a bottleneck,
// which BBR handles alone.
func (d *policerDetector) probeMetNoPolicer(b *bbrSender, queue bool) {
	found := "no loss"
	if queue {
		found = "a queue"
	}
	probed := d.probed()
	if d.proving {
		if d.limit.rate == 0 {
			d.backOff(b)
		}
		d.logf("not policed: %s above %s", found, formatMbps(probed.cap()))
	} else {
		interval := d.probeInterval
		d.remove()
		if !queue {
			d.cleared = true
			d.clearedAt = b.roundTripCount
			d.clearedInterval = interval
		}
		d.logf("cleared: %s above %s", found, formatMbps(probed.cap()))
	}
	d.resume(b)
}

// sameRate says that two rates are close enough to be the same policer.
func sameRate(a, b Bandwidth) bool {
	if a == 0 || b == 0 {
		return false
	}
	diff := float64(a) - float64(b)
	return max(diff, -diff) <= policerSameRate*float64(b)
}
