package congestion

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing/common/logger"
)

// The tests of the split drive the members of a budget directly, one interval
// at a time: every member sends what it has to send, or what it is allowed if
// that is less, and then reports.

const testBudgetRate = 190 * simMbit

var testBudgetNames atomic.Int64

// testBudgetName gives every test a budget of its own, also when the tests run
// more than once: the budgets are process-wide.
func testBudgetName(t *testing.T) string {
	return fmt.Sprint(t.Name(), "#", testBudgetNames.Add(1))
}

type testBudget struct {
	t       *testing.T
	name    string
	now     monotime.Time
	members []*budgetMember
}

func newTestBudget(t *testing.T) *testBudget {
	return &testBudget{t: t, name: testBudgetName(t), now: monotime.Now()}
}

// add puts a member in the budget that asks for the rate want.
func (b *testBudget) add(want float64) *budgetMember {
	return b.addWeighted(want, 1)
}

// addWeighted puts a member with the weight in the budget that asks for the rate want.
func (b *testBudget) addWeighted(want float64, weight uint32) *budgetMember {
	member := joinSharedBudget(b.name, uint64(testBudgetRate), weight, uint64(want), nil)
	b.t.Cleanup(member.leave)
	b.members = append(b.members, member)
	return member
}

// run lets the time pass in intervals. load[i] is what member i has to send, in
// bytes per second. A member with a negative load reports nothing.
func (b *testBudget) run(intervals int, load ...float64) {
	b.t.Helper()
	for range intervals {
		for i, member := range b.members {
			if load[i] < 0 || member.closed.Load() {
				continue
			}
			allowed := float64(member.limit(congestion.ByteCount(member.want.Load())))
			member.sent.Add(uint64(min(load[i], allowed) * budgetInterval.Seconds()))
		}
		b.now = b.now.Add(budgetInterval)
		for i, member := range b.members {
			if load[i] >= 0 {
				member.tick(b.now)
			}
		}
		b.requireSum()
	}
}

func (b *testBudget) requireSum() {
	b.t.Helper()
	stats, _ := LookupSharedBudget(b.name)
	if stats.Allocated > stats.Rate {
		b.t.Fatalf("the shares are %d B/s, above the budget of %d B/s", stats.Allocated, stats.Rate)
	}
}

func (b *testBudget) share(i int) float64 {
	return float64(b.members[i].share.Load())
}

func requireShare(t *testing.T, name string, share, want, tolerance float64) {
	t.Helper()
	if share < want*(1-tolerance) || share > want*(1+tolerance) {
		t.Errorf("%s: the share is %.2f Mbit/s, want %.2f", name, simMbits(share), simMbits(want))
	}
}

const all = testBudgetRate * 10 // a load that no share satisfies

func TestBudgetOneMemberHasTheBudget(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	budget.add(testBudgetRate)
	requireShare(t, "at once", budget.share(0), testBudgetRate, 0.001)
	budget.run(10, all)
	requireShare(t, "busy", budget.share(0), testBudgetRate, 0.001)
	budget.run(10, 0)
	// Nobody else asks, so the idle member keeps what is left.
	requireShare(t, "idle", budget.share(0), testBudgetRate, 0.001)
}

func TestBudgetBusyMembersHaveEqualShares(t *testing.T) {
	t.Parallel()
	for _, n := range []int{2, 4, 8, 32} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			budget := newTestBudget(t)
			load := make([]float64, n)
			for i := range n {
				budget.add(testBudgetRate)
				load[i] = all
			}
			budget.run(10, load...)
			var sum float64
			for i := range n {
				requireShare(t, fmt.Sprint("member ", i), budget.share(i), testBudgetRate/float64(n), 0.001)
				sum += budget.share(i)
			}
			requireShare(t, "sum", sum, testBudgetRate, 0.001)
		})
	}
}

func TestBudgetIdleMembersCostTheFloor(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	load := make([]float64, 8)
	for range load {
		budget.add(testBudgetRate)
	}
	load[0] = all
	budget.run(10, load...)
	floor := testBudgetRate * budgetFloorShare
	requireShare(t, "busy", budget.share(0), testBudgetRate-7*floor, 0.001)
	for i := 1; i < 8; i++ {
		requireShare(t, "idle", budget.share(i), floor, 0.001)
	}
	if budget.share(0) < 0.98*testBudgetRate {
		t.Errorf("the busy member has %.2f%% of the budget beside 7 idle ones", percent(budget.share(0), testBudgetRate))
	}
}

// With many members the floors together stay a small part of the budget.
func TestBudgetManyIdleMembers(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	load := make([]float64, 64)
	for range load {
		budget.add(testBudgetRate)
	}
	load[0] = all
	budget.run(10, load...)
	if budget.share(0) < (1-budgetFloorsShare)*testBudgetRate-1 {
		t.Errorf("the busy member has %.2f%% of the budget beside 63 idle ones", percent(budget.share(0), testBudgetRate))
	}
}

// A member that uses a part of its share keeps that with the headroom, and the
// busy member has the rest.
func TestBudgetPartLoad(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	budget.add(testBudgetRate)
	budget.add(testBudgetRate)
	const part = 40 * simMbit
	budget.run(10, part, all)
	floor := testBudgetRate * budgetFloorShare
	requireShare(t, "part load", budget.share(0), budgetHeadroom*part+floor, 0.001)
	requireShare(t, "busy", budget.share(1), testBudgetRate-budgetHeadroom*part-floor, 0.001)
	// It asks for more than its fair share now: both end with the half.
	budget.run(5, all, all)
	requireShare(t, "after", budget.share(0), testBudgetRate/2, 0.001)
	requireShare(t, "after", budget.share(1), testBudgetRate/2, 0.001)
}

// Members that ask for less than a fair share get what they ask for, and the
// others share the rest.
func TestBudgetOwnRates(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	for _, rate := range []float64{20, 40, 190, 190} {
		budget.add(rate * simMbit)
	}
	budget.run(10, all, all, all, all)
	for i, want := range []float64{20, 40, 65, 65} {
		requireShare(t, fmt.Sprint("member ", i), budget.share(i), want*simMbit, 0.001)
	}
}

// When every member asks for less than its part, each has its rate at once and
// the budget is not used up.
func TestBudgetUnderused(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	for range 3 {
		budget.add(30 * simMbit)
	}
	budget.run(2, 0, 0, 0)
	for i := range 3 {
		requireShare(t, "idle", budget.share(i), 30*simMbit, 0.001)
	}
}

func TestBudgetMemberStarts(t *testing.T) {
	t.Parallel()
	for _, busy := range []int{1, 3, 7} {
		t.Run(fmt.Sprint(busy), func(t *testing.T) {
			t.Parallel()
			budget := newTestBudget(t)
			load := make([]float64, busy+1)
			for i := range load {
				budget.add(testBudgetRate)
				load[i] = all
			}
			load[busy] = 0
			budget.run(10, load...)
			load[busy] = all
			fair := testBudgetRate / float64(busy+1)
			intervals := 0
			for budget.share(busy) < 0.99*fair {
				budget.run(1, load...)
				intervals++
				if intervals > 10 {
					t.Fatal("the member that started has no fair share after 10 intervals")
				}
			}
			t.Logf("beside %d busy members: the fair share after %d intervals", busy, intervals)
			if intervals > 3 {
				t.Errorf("the member that started has its fair share after %d intervals, want 3 at most", intervals)
			}
		})
	}
}

func TestBudgetMemberStops(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	budget.add(testBudgetRate)
	budget.add(testBudgetRate)
	budget.run(10, all, all)
	intervals := 0
	for budget.share(0) < 0.99*testBudgetRate {
		budget.run(1, all, 0)
		intervals++
		if intervals > 10 {
			t.Fatal("the busy member has no more after 10 intervals")
		}
	}
	t.Logf("the share of a member that stopped is free after %d intervals", intervals)
	if intervals > 3 {
		t.Errorf("the share was free after %d intervals, want 3 at most", intervals)
	}
}

func TestBudgetLeave(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	budget.add(testBudgetRate)
	budget.add(testBudgetRate)
	budget.run(10, all, all)
	budget.members[1].leave()
	budget.members[1].leave()
	stats, _ := LookupSharedBudget(budget.name)
	if stats.Senders != 1 {
		t.Fatalf("%d senders after one left, want 1", stats.Senders)
	}
	budget.run(1, all, all)
	requireShare(t, "the one that stays", budget.share(0), testBudgetRate, 0.001)
	// A sender that left does not come back, and sends next to nothing.
	if stats, _ := LookupSharedBudget(budget.name); stats.Senders != 1 {
		t.Fatalf("%d senders after the one that left reported again, want 1", stats.Senders)
	}
	if rate := budget.members[1].limit(congestion.ByteCount(testBudgetRate)); rate != budgetOutsideRate {
		t.Errorf("a sender that left may send %d B/s", rate)
	}
}

// A member that disappears without leaving: its share is free after a few
// intervals, and it is out of the budget after budgetStale.
func TestBudgetStaleMember(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	budget.add(testBudgetRate)
	budget.add(testBudgetRate)
	budget.run(10, all, all)
	budget.run(3, all, -1)
	floor := testBudgetRate * budgetFloorShare
	requireShare(t, "after 3 intervals", budget.share(0), testBudgetRate-floor, 0.001)
	budget.run(int(budgetStale/budgetInterval), all, -1)
	stats, _ := LookupSharedBudget(budget.name)
	if stats.Senders != 1 {
		t.Fatalf("%d senders after budgetStale, want 1", stats.Senders)
	}
	requireShare(t, "after budgetStale", budget.share(0), testBudgetRate, 0.001)
	// It was only idle: it is back with its next report.
	budget.run(1, all, 0)
	if stats, _ := LookupSharedBudget(budget.name); stats.Senders != 2 {
		t.Fatalf("%d senders after the stale one reported again, want 2", stats.Senders)
	}
	budget.run(3, all, all)
	requireShare(t, "back", budget.share(1), testBudgetRate/2, 0.001)
}

type warnLogger struct {
	logger.Logger
	access   sync.Mutex
	warnings int
}

func (l *warnLogger) Warn(args ...any) {
	l.access.Lock()
	l.warnings++
	l.access.Unlock()
}

// Senders that name one budget with different rates: the budget has the highest
// rate of the senders that are in it.
func TestBudgetDifferentRates(t *testing.T) {
	t.Parallel()
	log := &warnLogger{Logger: logger.NOP()}
	name := testBudgetName(t)
	small := joinSharedBudget(name, 100, 1, 100, log)
	defer small.leave()
	if log.warnings != 0 {
		t.Fatal("a warning for the first sender")
	}
	same := joinSharedBudget(name, 100, 1, 100, log)
	defer same.leave()
	if log.warnings != 0 {
		t.Fatal("a warning for the same rate")
	}
	large := joinSharedBudget(name, 400, 1, 400, log)
	if log.warnings != 1 {
		t.Fatalf("%d warnings for another rate, want 1", log.warnings)
	}
	if stats, _ := LookupSharedBudget(name); stats.Rate != 400 || stats.Senders != 3 {
		t.Fatalf("the budget is %+v, want the rate 400 and 3 senders", stats)
	}
	large.leave()
	stats, _ := LookupSharedBudget(name)
	if stats.Rate != 100 || stats.Allocated > 100 {
		t.Fatalf("the budget is %+v after the sender with the high rate left, want the rate 100", stats)
	}
}

func TestBudgetLookup(t *testing.T) {
	t.Parallel()
	name := testBudgetName(t)
	if _, found := LookupSharedBudget(name); found {
		t.Fatal("found a budget that nobody named")
	}
	sender := NewBrutalSenderWithOptions(1000, simPacketSize, BrutalOptions{Budget: name, BudgetBPS: 5000})
	if stats, found := LookupSharedBudget(name); !found || stats.Senders != 1 || stats.Rate != 5000 {
		t.Fatalf("the budget is %+v", stats)
	}
	sender.Close()
	if stats, _ := LookupSharedBudget(name); stats.Senders != 0 || stats.Rate != 0 {
		t.Fatalf("the budget is %+v after Close", stats)
	}
	// Without a name, or without a rate, there is no budget.
	if NewBrutalSenderWithOptions(1000, simPacketSize, BrutalOptions{BudgetBPS: 5000}).budget != nil ||
		NewBrutalSenderWithOptions(1000, simPacketSize, BrutalOptions{Budget: name}).budget != nil ||
		NewBrutalSender(1000, simPacketSize, false, nil).budget != nil {
		t.Fatal("a sender without a budget in its options has one")
	}
}

// The demand is what the senders would send without the budget: the rate of a
// sender held by its share, the floor for an idle one, and what a sender that is
// not held sent, with headroom.
func TestBudgetStatsDemand(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	budget.add(testBudgetRate)
	budget.add(testBudgetRate)
	demand := func() float64 {
		stats, _ := LookupSharedBudget(budget.name)
		return float64(stats.Demand)
	}
	requireShare(t, "before the first split", demand(), 0, 0)
	budget.run(10, all, all)
	requireShare(t, "two busy", demand(), 2*testBudgetRate, 0.001)
	budget.run(10, all, 0)
	requireShare(t, "one busy", demand(), testBudgetRate+testBudgetRate*budgetFloorShare, 0.001)
	budget.members[0].leave()
	requireShare(t, "the busy one left", demand(), testBudgetRate*budgetFloorShare, 0.001)
	// Neither sends budgetBusy of its share, so neither is held, and the demand
	// with its headroom is still above the rate.
	budget = newTestBudget(t)
	budget.add(testBudgetRate)
	budget.add(testBudgetRate)
	budget.run(10, 0.42*testBudgetRate, 0.42*testBudgetRate)
	for i := range 2 {
		if share := budget.share(i); 0.42*testBudgetRate >= budgetBusy*share {
			t.Errorf("member %d sends 0.42 of the rate and is held by a share of %.2f Mbit/s", i, simMbits(share))
		}
	}
	requireShare(t, "two under their shares", demand(), 2*(budgetHeadroom*0.42*testBudgetRate+testBudgetRate*budgetFloorShare), 0.001)
	if demand() <= testBudgetRate {
		t.Errorf("two senders under their shares: the demand %.2f Mbit/s is not above the rate", simMbits(demand()))
	}
}

// Sent counts every byte of the senders, and does not fall when a sender leaves
// or is taken out as stale.
func TestBudgetStatsSent(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	for range 3 {
		budget.add(testBudgetRate)
	}
	var last uint64
	// requireSent checks that Sent grew by the bytes since the last check.
	requireSent := func(step string, grown uint64) {
		t.Helper()
		stats, _ := LookupSharedBudget(budget.name)
		if stats.Sent != last+grown {
			t.Fatalf("%s: Sent is %d, want %d", step, stats.Sent, last+grown)
		}
		last = stats.Sent
	}
	send := func(i int, bytes congestion.ByteCount) {
		budget.members[i].onPacketSent(budget.now, bytes)
	}
	send(0, 1000)
	send(1, 2000)
	requireSent("before a split", 3000)
	budget.run(10, all, all, all)
	// The members sent their shares, which are rounded to whole bytes per second.
	stats, _ := LookupSharedBudget(budget.name)
	requireShare(t, "busy", float64(stats.Sent-last), 10*testBudgetRate*budgetInterval.Seconds(), 0.001)
	last = stats.Sent
	send(1, 500)
	budget.members[1].leave()
	requireSent("a sender left", 500)
	send(1, 700)
	requireSent("a closed sender sent", 0)
	send(2, 300)
	budget.run(int(budgetStale/budgetInterval)+2, all, -1, -1)
	if stats, _ := LookupSharedBudget(budget.name); stats.Senders != 1 {
		t.Fatalf("%d senders after budgetStale, want 1", stats.Senders)
	}
	stats, _ = LookupSharedBudget(budget.name)
	if stats.Sent < last+300 {
		t.Fatalf("Sent is %d after a sender was taken out as stale, want at least %d", stats.Sent, last+300)
	}
	last = stats.Sent
	// The stale sender is back with its next packet, and its bytes count.
	send(2, 400)
	requireSent("the stale sender is back", 400)
}

// SharedBudgets lists every budget by name, and keeps a budget whose senders all
// left, with its Sent.
func TestSharedBudgets(t *testing.T) {
	t.Parallel()
	// One base name, so that the two names sort as a and b whatever its counter is.
	base := testBudgetName(t)
	first, second := base+"-a", base+"-b"
	a := joinSharedBudget(first, 5000, 1, 5000, nil)
	b := joinSharedBudget(second, 8000, 1, 8000, nil)
	defer b.leave()
	a.onPacketSent(monotime.Now(), 1200)
	a.leave()
	found := make(map[string]SharedBudgetStats)
	all := SharedBudgets()
	for i, stats := range all {
		if i > 0 && all[i-1].Name >= stats.Name {
			t.Fatalf("the budgets are not sorted by name: %q before %q", all[i-1].Name, stats.Name)
		}
		if stats.Name == first || stats.Name == second {
			found[stats.Name] = stats
		}
	}
	if len(found) != 2 {
		t.Fatalf("found %d of the two budgets", len(found))
	}
	if found[first] != (SharedBudgetStats{Name: first, Sent: 1200}) {
		t.Errorf("the budget whose sender left is %+v", found[first])
	}
	if stats := found[second]; stats.Rate != 8000 || stats.Senders != 1 || stats.Allocated != 8000 {
		t.Errorf("the budget with a sender is %+v", stats)
	}
}

// Random loads, members that come and go: the shares are never above the budget.
func TestBudgetSumNeverAboveTheBudget(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewSource(1))
	budget := newTestBudget(t)
	var load []float64
	for step := range 2000 {
		switch {
		case len(budget.members) < 2 || random.Intn(10) == 0 && len(budget.members) < 24:
			budget.add(testBudgetRate * (0.05 + random.Float64()))
			load = append(load, 0)
			budget.requireSum()
		case random.Intn(20) == 0:
			budget.members[random.Intn(len(budget.members))].leave()
			budget.requireSum()
		}
		for i := range load {
			switch random.Intn(8) {
			case 0:
				load[i] = all
			case 1:
				load[i] = 0
			case 2:
				load[i] = random.Float64() * testBudgetRate
			case 3:
				if step%50 < 25 {
					load[i] = -1
				}
			}
		}
		budget.run(1, load...)
	}
}

// Senders in goroutines of their own, as the connections are, for the race detector.
func TestBudgetConcurrentSenders(t *testing.T) {
	t.Parallel()
	const budgetRate = 10 * simMbit
	name := testBudgetName(t)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var group sync.WaitGroup
	for i := range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			for ctx.Err() == nil {
				sender := NewBrutalSenderWithOptions(uint64(budgetRate), simPacketSize, BrutalOptions{Budget: name, BudgetBPS: uint64(budgetRate), PolicingAware: i%2 == 0})
				sender.SetRTTStatsProvider(&simRTTStats{smoothed: 10 * time.Millisecond})
				var number congestion.PacketNumber
				deadline := time.Now().Add(time.Duration(50+20*i) * time.Millisecond)
				for ctx.Err() == nil && time.Now().Before(deadline) {
					now := monotime.Now()
					if sender.CanSend(0) && sender.HasPacingBudget(now) {
						sender.OnPacketSent(now, 0, number, simPacketSize, true)
						sender.OnCongestionEventEx(0, now, []congestion.AckedPacketInfo{{PacketNumber: number, BytesAcked: simPacketSize, SentTime: now}}, nil)
						number++
					} else {
						_ = sender.TimeUntilSend(0)
						time.Sleep(50 * time.Microsecond)
					}
				}
				if i%4 != 3 {
					sender.Close()
				}
			}
		}()
	}
	group.Add(1)
	go func() {
		defer group.Done()
		for ctx.Err() == nil {
			if stats, _ := LookupSharedBudget(name); stats.Allocated > stats.Rate {
				t.Errorf("the shares are %d B/s, above the budget of %d B/s", stats.Allocated, stats.Rate)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	group.Wait()
}
