package congestion

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// A sender in a budget with no share and a round trip on the loopback
// interface: its window is two packets, not zero, so it still sends.
func TestBrutalBudgetWindowIsTwoPacketsAtLeast(t *testing.T) {
	t.Parallel()
	sender := NewBrutalSenderWithOptions(1_000_000, simPacketSize, BrutalOptions{Budget: testBudgetName(t), BudgetBPS: 1_000_000})
	defer sender.Close()
	sender.SetRTTStatsProvider(&simRTTStats{smoothed: 200 * time.Microsecond})
	sender.budget.share.Store(0)
	if window := sender.GetCongestionWindow(); window != minCongestionWindowPackets*simPacketSize {
		t.Errorf("the window is %d bytes, want %d packets of %d", window, minCongestionWindowPackets, simPacketSize)
	}
	if !sender.CanSend(0) {
		t.Error("the sender cannot send with nothing in flight")
	}
}

// A sender in a budget that waits for its pacer looks at its share again after
// budgetWake at most; one without a budget waits for its pacer.
func TestBrutalBudgetWakesForItsShare(t *testing.T) {
	t.Parallel()
	const rate = 3000 // the floor of a budget: a packet takes 400 ms
	wait := func(options BrutalOptions) time.Duration {
		sender := NewBrutalSenderWithOptions(rate, simPacketSize, options)
		defer sender.Close()
		sender.SetRTTStatsProvider(&simRTTStats{smoothed: 10 * time.Millisecond})
		if sender.budget != nil {
			sender.budget.share.Store(rate)
		}
		now := monotime.Now()
		var number congestion.PacketNumber
		for sender.HasPacingBudget(now) {
			sender.OnPacketSent(now, 0, number, simPacketSize, true)
			number++
		}
		return sender.TimeUntilSend(0).Sub(now)
	}
	if without := wait(BrutalOptions{}); without < 300*time.Millisecond {
		t.Errorf("a sender without a budget waits %v, want its pacer's 400 ms", without)
	}
	if with := wait(BrutalOptions{Budget: testBudgetName(t), BudgetBPS: rate}); with > budgetWake+10*time.Millisecond {
		t.Errorf("a sender in a budget waits %v, want %v at most", with, budgetWake)
	}
}
