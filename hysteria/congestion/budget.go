package congestion

import (
	"cmp"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing/common/logger"
)

// A shared budget is one send rate for several Brutal senders. Brutal is per
// connection: N connections that each send at the rate of the line send N times
// the line. With a budget every sender may still send at its own rate, and the
// sum of the senders of the budget stays at the rate of the budget.
//
// The budget is a rate on the wire. A sender asks for the rate it sends at
// without a budget, which is its configured rate with the loss compensation of
// Brutal on top (bps/ackRate), or the rate of its policing controller. It sends
// at the lower of that rate and its share. So the loss compensation happens
// inside the share and never above it: senders that are held by their shares
// send the budget and no more, whatever they lose.
//
// The split is max-min fair by demand, and is made again every budgetInterval by
// the first sender that reports after it (no goroutine, no timer). The demand of
// a sender comes from what it sent in the last interval:
//
//   - a sender that sent less than budgetBusy of what it was allowed is not held
//     by its share. Its demand is what it sent (the higher of the last two
//     intervals) with budgetHeadroom on top, and at least the floor.
//   - a sender that used what it was allowed is held by its share, and its demand
//     is the rate it asks for. Its share grows at most budgetGrowth times per
//     interval, from at least budgetStartShare of the budget, so that a short
//     burst on an idle connection takes little from the busy ones, and a
//     connection that starts has its fair share after a few intervals.
//
// The shares are filled from the lowest demand up, so what a sender does not
// ask for goes to the senders that ask for more, in equal parts. What is left
// when every demand is met goes to all senders in equal parts, up to the rate
// each asks for: a sender that starts on a budget nobody uses starts at once.
//
// A sender may have a weight (one if it names none), and the parts are then in
// proportion to the weights: the split is weighted max-min fair. Senders that
// all ask for more than the budget have weight/(sum of the weights) of it each,
// and a sender that asks for less than its weighted part keeps what it asks for,
// as above. A weight is a share, not a priority: a sender with a high weight
// never takes the whole budget from a busy sender with a low weight. A strict
// priority would let one class starve the others, and a weight of a hundred
// beside senders of weight one comes close to it where that is what is wanted.
// The weights hold across processes too: a budget socket splits the rate between
// the senders of all its processes with the same weighted split (see
// budget_socket.go).
//
// The sum of the shares is never above the rate of the budget. Each sender
// paces with a token bucket of its own, whose burst is ten packets or four
// milliseconds of its share. So in any stretch of time the senders together send
// at most the budget for that time and one burst: four milliseconds of the
// budget, and ten packets for each sender.
const (
	budgetInterval = 100 * time.Millisecond
	// A sender that reported nothing for this long is taken out: its connection
	// is gone without Close, or it is idle. An idle sender joins again with its
	// next packet.
	budgetStale = 5 * time.Second
	// budgetHeadroom is above 1/budgetBusy, so the share of a sender that cannot
	// use budgetBusy of it (a slow sender, a coarse timer) still grows with it.
	budgetBusy     = 0.9
	budgetHeadroom = 1.25
	budgetGrowth   = 8
	// The lowest demand of a sender that is held by its share, as a part of the budget.
	budgetStartShare = 1.0 / 32
	// The floor is the share of an idle sender: budgetFloorShare of the budget,
	// and for all senders together at most budgetFloorsShare of it.
	budgetFloorShare  = 1.0 / 400
	budgetFloorsShare = 1.0 / 50
	// The floor is not under this rate, in bytes per second, unless the budget is
	// too small to give it to every sender.
	budgetFloorMin = 3000
	// The rate of a sender that is not in the budget (closed, or taken out as
	// stale and not back yet), in bytes per second. It keeps the pacer working.
	budgetOutsideRate = 1500
)

var (
	sharedBudgetAccess sync.Mutex
	sharedBudgets      = make(map[string]*SharedBudget)
)

// SharedBudget is a send rate that the Brutal senders which name it share. The
// budgets are process-wide and are found by name.
type SharedBudget struct {
	name string
	// nextSplit is the time of the next split, for the check without the lock.
	nextSplit atomic.Int64

	access    sync.Mutex
	total     float64 // bytes per second
	members   []*budgetMember
	sent      uint64 // bytes the senders sent, without what the members hold since the last split
	lastSplit monotime.Time
	order     []*budgetMember // scratch of split

	// link joins the budget with the budgets of other processes, nil without
	// one. See budget_socket.go.
	link atomic.Pointer[budgetLink]
}

// SharedBudgetStats is the state of a budget at one moment.
type SharedBudgetStats struct {
	Name string
	// Rate is the rate of the budget, in bytes per second: the highest rate that
	// a sender in the budget named. Zero when the budget has no sender.
	Rate uint64
	// Senders is the number of senders in the budget.
	Senders int
	// Allocated is the sum of the shares, in bytes per second.
	Allocated uint64
	// Demand is the sum of the demands of the last split, in bytes per second:
	// what the senders would send without the budget, as the split estimates it
	// from what each sent (see the top of this file). It has headroom: a sender
	// that is not held asks for budgetHeadroom times what it sent, and a held
	// sender for up to budgetGrowth times its share. So a Demand a little above
	// Rate does not show that the budget holds a sender back; one well above
	// budgetHeadroom times Rate does.
	Demand uint64
	// Sent is the number of bytes the senders sent since the budget was made.
	// It only grows: a sender that leaves keeps its bytes in it.
	Sent uint64
}

// LookupSharedBudget returns the state of the budget with the name, and false if
// no sender ever named it.
func LookupSharedBudget(name string) (SharedBudgetStats, bool) {
	sharedBudgetAccess.Lock()
	budget := sharedBudgets[name]
	sharedBudgetAccess.Unlock()
	if budget == nil {
		return SharedBudgetStats{}, false
	}
	return budget.Stats(), true
}

// SharedBudgets returns the state of every budget that a sender ever named, by
// name. A budget stays after its last sender left, with no senders and a rate of
// zero, and keeps its Sent.
func SharedBudgets() []SharedBudgetStats {
	sharedBudgetAccess.Lock()
	budgets := make([]*SharedBudget, 0, len(sharedBudgets))
	for _, budget := range sharedBudgets {
		budgets = append(budgets, budget)
	}
	sharedBudgetAccess.Unlock()
	stats := make([]SharedBudgetStats, 0, len(budgets))
	for _, budget := range budgets {
		stats = append(stats, budget.Stats())
	}
	slices.SortFunc(stats, func(x, y SharedBudgetStats) int {
		return cmp.Compare(x.Name, y.Name)
	})
	return stats
}

func (b *SharedBudget) Stats() SharedBudgetStats {
	b.access.Lock()
	defer b.access.Unlock()
	stats := SharedBudgetStats{Name: b.name, Rate: uint64(b.total), Senders: len(b.members), Sent: b.sent}
	var demand float64
	for _, member := range b.members {
		stats.Allocated += member.share.Load()
		stats.Sent += member.sent.Load()
		demand += member.demand
	}
	stats.Demand = uint64(demand)
	return stats
}

// budgetMember is one sender in a budget. The sender writes want, sent and seen
// from the loop of its connection, the budget writes the rest under its lock.
type budgetMember struct {
	budget *SharedBudget
	// declared is the rate of the budget that the options of this sender named.
	declared float64
	weight   float64

	want   atomic.Uint64 // the rate the sender asks for, bytes per second
	sent   atomic.Uint64 // bytes sent since the last split
	seen   atomic.Int64  // the time of the last report
	share  atomic.Uint64 // bytes per second
	joined atomic.Bool
	closed atomic.Bool

	// The split: what the member sent in the interval before the last split, in
	// bytes per second, and the rate it asked for, its demand and its new share.
	used   float64
	asked  float64
	demand float64
	next   float64
}

// joinSharedBudget puts a new sender in the budget with the name. Senders that
// name one budget with different rates get the highest rate of those that are in
// the budget, and a warning. A weight of zero is one. Senders with different
// weights in one budget are normal.
func joinSharedBudget(name string, budgetBPS uint64, weight uint32, want uint64, logger logger.Logger) *budgetMember {
	sharedBudgetAccess.Lock()
	budget := sharedBudgets[name]
	if budget == nil {
		budget = &SharedBudget{name: name}
		sharedBudgets[name] = budget
	}
	sharedBudgetAccess.Unlock()
	member := &budgetMember{budget: budget, declared: float64(budgetBPS), weight: float64(max(weight, 1))}
	member.want.Store(want)
	now := monotime.Now()
	member.seen.Store(int64(now))
	other := budget.join(member, now)
	if other != 0 && other != float64(budgetBPS) && logger != nil {
		logger.Warn("brutal budget ", name, ": this sender names a rate of ", budgetBPS, " B/s and another one ", uint64(other),
			" B/s, the budget takes the highest rate of its senders")
	}
	return member
}

// limit records the rate the sender asks for, and returns the rate it may send at.
func (m *budgetMember) limit(want congestion.ByteCount) congestion.ByteCount {
	m.want.Store(uint64(max(want, 0)))
	share := congestion.ByteCount(m.share.Load())
	if share == 0 {
		share = budgetOutsideRate
	}
	return min(want, share)
}

// tick is called with the time of every event of the sender. It brings a sender
// back that was taken out as stale, and makes the split when it is due.
func (m *budgetMember) tick(now monotime.Time) {
	m.seen.Store(int64(now))
	if !m.joined.Load() {
		if m.closed.Load() {
			return
		}
		m.budget.join(m, now)
	}
	if int64(now) >= m.budget.nextSplit.Load() {
		m.budget.split(now)
	}
}

func (m *budgetMember) onPacketSent(now monotime.Time, bytes congestion.ByteCount) {
	m.sent.Add(uint64(bytes))
	m.tick(now)
}

func (m *budgetMember) leave() {
	if m.closed.Swap(true) {
		return
	}
	b := m.budget
	b.access.Lock()
	defer b.access.Unlock()
	if index := slices.Index(b.members, m); index >= 0 {
		b.members = slices.Delete(b.members, index, index+1)
	}
	m.drop()
	b.fit()
}

// drop takes the member out, under the lock of the budget. What it sent goes to
// the budget.
func (m *budgetMember) drop() {
	m.joined.Store(false)
	m.share.Store(0)
	m.budget.sent += m.sent.Swap(0)
	m.used, m.demand = 0, 0
}

// join adds the member, and returns the rate of the budget before it if the
// budget had members. The member gets what the others do not have, and at least
// the floor, which the others then give up.
func (b *SharedBudget) join(m *budgetMember, now monotime.Time) (totalBefore float64) {
	b.access.Lock()
	defer b.access.Unlock()
	if m.joined.Load() || m.closed.Load() {
		return 0
	}
	if len(b.members) > 0 {
		totalBefore = b.total
	} else {
		b.lastSplit = now
		b.nextSplit.Store(int64(now.Add(budgetInterval)))
	}
	b.members = append(b.members, m)
	b.total = max(b.total, m.declared)
	m.joined.Store(true)
	m.share.Store(0)
	capacity := b.capacity()
	floor := min(b.floor(), capacity)
	var others float64
	for _, member := range b.members {
		others += float64(member.share.Load())
	}
	if free := capacity - others; free >= floor {
		m.share.Store(uint64(free))
	} else {
		scale := (capacity - floor) / others
		for _, member := range b.members {
			member.share.Store(uint64(float64(member.share.Load()) * scale))
		}
		m.share.Store(uint64(floor))
	}
	return totalBefore
}

// fit sets the rate of the budget from its members, and lowers the shares if
// they are above it now.
func (b *SharedBudget) fit() {
	b.total = 0
	var shares float64
	for _, member := range b.members {
		b.total = max(b.total, member.declared)
		shares += float64(member.share.Load())
	}
	if shares > b.total {
		scale := b.total / shares
		for _, member := range b.members {
			member.share.Store(uint64(float64(member.share.Load()) * scale))
		}
	}
}

// floor is the share of an idle member.
func (b *SharedBudget) floor() float64 {
	n := float64(len(b.members))
	floor := min(b.total*budgetFloorShare, b.total*budgetFloorsShare/n)
	return max(floor, min(budgetFloorMin, b.total/(4*n)))
}

// split gives every member its share for the next interval.
func (b *SharedBudget) split(now monotime.Time) {
	if !b.access.TryLock() {
		// Another member makes the split.
		return
	}
	defer b.access.Unlock()
	if int64(now) < b.nextSplit.Load() {
		return
	}
	window := now.Sub(b.lastSplit).Seconds()
	b.lastSplit = now
	b.nextSplit.Store(int64(now.Add(budgetInterval)))

	stale := false
	for _, member := range b.members {
		if now.Sub(monotime.Time(member.seen.Load())) > budgetStale {
			stale = true
			break
		}
	}
	if stale {
		kept := b.members[:0]
		for _, member := range b.members {
			if now.Sub(monotime.Time(member.seen.Load())) > budgetStale {
				member.drop()
			} else {
				kept = append(kept, member)
			}
		}
		clear(b.members[len(kept):])
		b.members = kept
		b.fit()
	}
	if len(b.members) == 0 {
		return
	}

	floor := b.floor()
	for _, member := range b.members {
		member.asked = float64(member.want.Load())
		allowed := min(member.asked, float64(member.share.Load()))
		sent := member.sent.Swap(0)
		b.sent += sent
		used := float64(sent) / window
		var demand float64
		if used >= budgetBusy*allowed {
			demand = max(budgetGrowth*allowed, b.total*budgetStartShare)
		} else {
			demand = budgetHeadroom*max(used, member.used) + floor
		}
		member.demand = min(max(demand, floor), member.asked)
		member.used = used
	}
	b.order = append(b.order[:0], b.members...)
	// The demands, from the lowest for the weight up: each member gets its
	// demand, or its weighted part of what is left if that is less.
	var weights float64
	for _, member := range b.order {
		weights += member.weight
	}
	slices.SortFunc(b.order, func(x, y *budgetMember) int {
		return cmp.Compare(x.demand/x.weight, y.demand/y.weight)
	})
	left, unserved := b.capacity(), weights
	for _, member := range b.order {
		member.next = min(member.demand, left*member.weight/unserved)
		left -= member.next
		unserved -= member.weight
	}
	// What is left when every demand is met, in weighted parts up to the rate
	// each member asks for.
	if left > 1 {
		slices.SortFunc(b.order, func(x, y *budgetMember) int {
			return cmp.Compare((x.asked-x.next)/x.weight, (y.asked-y.next)/y.weight)
		})
		unserved = weights
		for _, member := range b.order {
			extra := max(0, min(member.asked-member.next, left*member.weight/unserved))
			member.next += extra
			left -= extra
			unserved -= member.weight
		}
	}
	for _, member := range b.order {
		member.share.Store(uint64(member.next))
	}
	clear(b.order)
}
