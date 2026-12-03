package congestion

import (
	"fmt"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing/common/logger"
)

const (
	pktInfoSlotCount           = 5 // slot index is based on seconds, so this is basically how many seconds we sample
	minSampleCount             = 50
	minAckRate                 = 0.8
	congestionWindowMultiplier = 2
	// The congestion window is never under this many packets. A low rate on a
	// short path (the floor of a budget on a LAN) gives a window of less than one
	// byte, and a sender with such a window never sends, so its rate never grows.
	minCongestionWindowPackets = 2
	debugPrintInterval         = 2
)

var _ congestion.CongestionControlEx = &BrutalSender{}

type BrutalSender struct {
	rttStats        congestion.RTTStatsProvider
	bps             congestion.ByteCount
	maxDatagramSize congestion.ByteCount
	pacer           *pacer

	pktInfoSlots          [pktInfoSlotCount]pktInfo
	ackRate               float64
	debug                 bool
	logger                logger.Logger
	lastAckPrintTimestamp int64

	// policing is the controller of the policing-aware mode, nil when the mode is off.
	policing *policingController
	// budget is the place of the sender in a shared budget, nil without one.
	budget                   *budgetMember
	lastBudgetPrintTimestamp int64
}

// BrutalOptions are the options of a Brutal sender besides its rate.
type BrutalOptions struct {
	// PolicingAware turns on the policing-aware mode. See brutal_policing.go.
	PolicingAware bool
	// Budget names the shared budget the sender takes its share of, and BudgetBPS
	// is the rate of that budget in bytes per second. Without a name the sender
	// has no budget. See budget.go.
	Budget    string
	BudgetBPS uint64
	// BudgetWeight is the weight of the sender in its budget: senders that are
	// held by the budget have parts of it in proportion to their weights. Zero
	// is one.
	BudgetWeight uint32
	Debug        bool
	Logger       logger.Logger
}

type pktInfo struct {
	Timestamp int64
	AckCount  uint64
	LossCount uint64
}

func NewBrutalSender(bps uint64, initialMaxDatagramSize congestion.ByteCount, debug bool, logger logger.Logger) *BrutalSender {
	return NewBrutalSenderWithPolicing(bps, initialMaxDatagramSize, false, debug, logger)
}

// NewBrutalSenderWithPolicing makes a Brutal sender that, if policingAware is set,
// keeps its rate under random loss, lowers it when the path cannot carry it, and
// probes for the configured rate again later. It never sends above bps then, and
// does not compensate loss by sending more. See brutal_policing.go.
func NewBrutalSenderWithPolicing(bps uint64, initialMaxDatagramSize congestion.ByteCount, policingAware bool, debug bool, logger logger.Logger) *BrutalSender {
	return NewBrutalSenderWithOptions(bps, initialMaxDatagramSize, BrutalOptions{PolicingAware: policingAware, Debug: debug, Logger: logger})
}

// NewBrutalSenderWithOptions makes a Brutal sender. With options.Budget the
// sender joins that shared budget and sends at the lower of its own rate and its
// share. The owner of the sender must call Close when the connection or the path
// of the sender closes, so that the share goes back to the budget at once.
func NewBrutalSenderWithOptions(bps uint64, initialMaxDatagramSize congestion.ByteCount, options BrutalOptions) *BrutalSender {
	bs := &BrutalSender{
		bps:             congestion.ByteCount(bps),
		maxDatagramSize: initialMaxDatagramSize,
		ackRate:         1,
		debug:           options.Debug,
		logger:          options.Logger,
	}
	if options.Budget != "" && options.BudgetBPS > 0 {
		bs.budget = joinSharedBudget(options.Budget, options.BudgetBPS, options.BudgetWeight, bps, options.Logger)
	}
	if options.PolicingAware {
		var logf func(format string, a ...any)
		if options.Debug {
			logf = bs.debugPrint
		}
		bs.policing = newPolicingController(float64(bps), func() time.Duration {
			return bs.rttStats.SmoothedRTT()
		}, logf)
	}
	bs.pacer = newPacer(initialMaxDatagramSize, bs.sendRate)
	return bs
}

// sendRate is the rate on the wire, in bytes per second: the rate the sender
// asks for, or its share of the budget if that is lower.
func (b *BrutalSender) sendRate() congestion.ByteCount {
	rate := b.wantRate()
	if b.budget != nil {
		return b.budget.limit(rate)
	}
	return rate
}

// wantRate is the rate the sender sends at without a budget: the configured rate
// and the loss compensation on top of it, or the rate of the policing controller.
func (b *BrutalSender) wantRate() congestion.ByteCount {
	if b.policing != nil {
		return congestion.ByteCount(b.policing.pacingRate())
	}
	return congestion.ByteCount(float64(b.bps) / b.ackRate)
}

// Close takes the sender out of its shared budget. A sender without a budget
// needs no Close. The sender still works after it, at the lowest rate of the budget.
func (b *BrutalSender) Close() {
	if b.budget != nil {
		b.budget.leave()
	}
}

func (b *BrutalSender) SetRTTStatsProvider(rttStats congestion.RTTStatsProvider) {
	b.rttStats = rttStats
}

func (b *BrutalSender) TimeUntilSend(bytesInFlight congestion.ByteCount) monotime.Time {
	next := b.pacer.TimeUntilSend()
	if b.budget != nil && !next.IsZero() {
		// The time of the pacer comes from the share when the sender asked. A
		// share that grows while the sender waits must not wait for it: at the
		// floor of the budget one packet takes almost half a second.
		next = min(next, monotime.Now().Add(budgetWake))
	}
	return next
}

func (b *BrutalSender) HasPacingBudget(now monotime.Time) bool {
	if b.budget != nil {
		b.budget.tick(now)
	}
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

func (b *BrutalSender) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight < b.GetCongestionWindow()
}

func (b *BrutalSender) GetCongestionWindow() congestion.ByteCount {
	rtt := b.rttStats.SmoothedRTT()
	if rtt <= 0 {
		return 10240
	}
	window := congestion.ByteCount(float64(b.sendRate()) * rtt.Seconds() * congestionWindowMultiplier)
	return max(window, minCongestionWindowPackets*b.maxDatagramSize)
}

func (b *BrutalSender) OnPacketSent(sentTime monotime.Time, bytesInFlight congestion.ByteCount,
	packetNumber congestion.PacketNumber, bytes congestion.ByteCount, isRetransmittable bool,
) {
	if b.budget != nil {
		b.budget.onPacketSent(sentTime, bytes)
	}
	b.pacer.SentPacket(sentTime, bytes)
	if b.policing != nil {
		b.policing.onPacketSent(sentTime, packetNumber)
	}
}

func (b *BrutalSender) OnPacketAcked(number congestion.PacketNumber, ackedBytes congestion.ByteCount,
	priorInFlight congestion.ByteCount, eventTime monotime.Time,
) {
	// Stub
}

func (b *BrutalSender) OnCongestionEvent(number congestion.PacketNumber, lostBytes congestion.ByteCount,
	priorInFlight congestion.ByteCount,
) {
	// Stub
}

func (b *BrutalSender) OnCongestionEventEx(priorInFlight congestion.ByteCount, eventTime monotime.Time, ackedPackets []congestion.AckedPacketInfo, lostPackets []congestion.LostPacketInfo) {
	currentTimestamp := int64(time.Duration(eventTime) / time.Second)
	slot := currentTimestamp % pktInfoSlotCount
	if b.pktInfoSlots[slot].Timestamp == currentTimestamp {
		b.pktInfoSlots[slot].LossCount += uint64(len(lostPackets))
		b.pktInfoSlots[slot].AckCount += uint64(len(ackedPackets))
	} else {
		// uninitialized slot or too old, reset
		b.pktInfoSlots[slot].Timestamp = currentTimestamp
		b.pktInfoSlots[slot].AckCount = uint64(len(ackedPackets))
		b.pktInfoSlots[slot].LossCount = uint64(len(lostPackets))
	}
	b.updateAckRate(currentTimestamp)
	if b.policing != nil {
		b.policing.onCongestionEvent(eventTime, ackedPackets, lostPackets)
	}
	if b.budget != nil {
		b.budget.tick(eventTime)
		if b.debug && currentTimestamp-b.lastBudgetPrintTimestamp >= debugPrintInterval {
			b.lastBudgetPrintTimestamp = currentTimestamp
			stats := b.budget.budget.Stats()
			b.debugPrint("Budget %s: share %d of %d B/s, wanted %d B/s, %d senders",
				stats.Name, b.budget.share.Load(), stats.Rate, b.wantRate(), stats.Senders)
		}
	}
}

func (b *BrutalSender) OnAppLimited(bytesInFlight congestion.ByteCount) {
}

func (b *BrutalSender) OnPacketNeutered(packetNumber congestion.PacketNumber) {
}

func (b *BrutalSender) OnPacketsLost(leastUnacked congestion.PacketNumber) {
}

func (b *BrutalSender) SetMaxDatagramSize(size congestion.ByteCount) {
	b.maxDatagramSize = size
	b.pacer.SetMaxDatagramSize(size)
	if b.debug {
		b.debugPrint("SetMaxDatagramSize: %d", size)
	}
}

func (b *BrutalSender) updateAckRate(currentTimestamp int64) {
	minTimestamp := currentTimestamp - pktInfoSlotCount
	var ackCount, lossCount uint64
	for _, info := range b.pktInfoSlots {
		if info.Timestamp < minTimestamp {
			continue
		}
		ackCount += info.AckCount
		lossCount += info.LossCount
	}
	if ackCount+lossCount < minSampleCount {
		b.ackRate = 1
		if b.canPrintAckRate(currentTimestamp) {
			b.lastAckPrintTimestamp = currentTimestamp
			b.debugPrint("Not enough samples (total=%d, ack=%d, loss=%d, rtt=%d)",
				ackCount+lossCount, ackCount, lossCount, b.rttStats.SmoothedRTT().Milliseconds())
		}
		return
	}
	rate := float64(ackCount) / float64(ackCount+lossCount)
	if rate < minAckRate {
		b.ackRate = minAckRate
		if b.canPrintAckRate(currentTimestamp) {
			b.lastAckPrintTimestamp = currentTimestamp
			b.debugPrint("ACK rate too low: %.2f, clamped to %.2f (total=%d, ack=%d, loss=%d, rtt=%d)",
				rate, minAckRate, ackCount+lossCount, ackCount, lossCount, b.rttStats.SmoothedRTT().Milliseconds())
		}
		return
	}
	b.ackRate = rate
	if b.canPrintAckRate(currentTimestamp) {
		b.lastAckPrintTimestamp = currentTimestamp
		b.debugPrint("ACK rate: %.2f (total=%d, ack=%d, loss=%d, rtt=%d)",
			rate, ackCount+lossCount, ackCount, lossCount, b.rttStats.SmoothedRTT().Milliseconds())
	}
}

func (b *BrutalSender) InSlowStart() bool {
	return false
}

func (b *BrutalSender) InRecovery() bool {
	return false
}

func (b *BrutalSender) MaybeExitSlowStart() {}

func (b *BrutalSender) OnRetransmissionTimeout(packetsRetransmitted bool) {}

func (b *BrutalSender) canPrintAckRate(currentTimestamp int64) bool {
	return b.debug && currentTimestamp-b.lastAckPrintTimestamp >= debugPrintInterval
}

func (b *BrutalSender) debugPrint(format string, a ...any) {
	b.logger.Debug("[brutal] ", fmt.Sprintf(format, a...))
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
