package congestion

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/monotime"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// A budget socket makes the budgets of several processes one budget. Each
// process that opens the socket of a budget is in it, and its senders together
// send at most the share of their process. The shares of the processes
// together are at most the rate of the budget.
//
// The first process that finds no other one on the socket listens on it, and
// is the coordinator. The others connect to it. Every budgetInterval each
// process makes the split of its own budget, and a process that is not the
// coordinator sends what its senders ask for to the coordinator: the demand, the
// rate and the weight of each sender, as the split computed them (see split).
// The coordinator splits the rate of the budget between all senders of all
// processes, as one budget in one process would, weighted max-min fair by
// demand, and sends each process the sum of the shares of its senders. A process
// then splits its share between its own senders, with the same demands and
// weights, so each sender gets what it would get in one budget, one interval
// later. A smaller share lowers the shares of the senders at once.
//
// Two things in the Brutal sender matter more here than in one process. A
// share changes while the senders of the process wait for their pacers, so a
// sender in a budget looks at its share again every budgetWake; without it a
// sender that waits for a packet at a low rate seems idle to the next splits
// when its share grows, and stays low. And a sender with no share yet, on a
// short round trip, would have a window of zero bytes and never send again;
// the window of a Brutal sender is two packets at least
// (minCongestionWindowPackets).
//
// A process that loses its coordinator keeps its last share, and connects again
// or becomes the coordinator itself at its next interval. When no coordinator
// gives it a share for budgetLinkFallback, it sends at the full rate of its own
// budget, and says so in the log. A new coordinator, and a coordinator that
// dropped a process, give no process more than it sends at for budgetLinkGrace,
// so that the processes that keep their last share while they connect again are
// not above the budget together. A process that leaves for good frees its share
// after budgetLinkGrace.
//
// A socket file that a process left when it ended (a crash) is replaced by the
// next process that finds nobody listening on it. The coordinator checks every
// interval that the socket file is still its own, and stops being the
// coordinator when another process replaced it. It gives the socket the mode
// budgetSocketMode, so the processes may run as different users that share the
// group of the socket. The directory of the socket must let all of them create
// and remove files in it; it is the boundary of trust, because a process that
// can connect can ask for any share.
//
// The rate of the budget is the one of the coordinator. A process whose own
// budget names another rate uses the shares of the coordinator anyway, with a
// warning.
const (
	// A process that hears nothing from the other end of its connection for
	// this long closes it: a process that sends no demands, or a coordinator that
	// sends no share.
	budgetLinkTimeout = time.Second
	// A process keeps its last share for this long without a coordinator.
	budgetLinkFallback = 3 * time.Second
	// For this long after a process becomes the coordinator, or after the
	// coordinator drops a process, no process gets more than it sends at.
	budgetLinkGrace        = 5 * budgetInterval
	budgetLinkWriteTimeout = budgetInterval / 4
	budgetSocketMode       = 0o660
	// The most processes that one coordinator serves.
	budgetMaxPeers = 64
	// The most demands in one message. A process with more senders merges
	// neighbouring demands; see compactBudgetDemands.
	budgetMaxDemands = 1024
	// The most senders of one demand.
	budgetMaxCount = 1 << 20
	// The highest weight of a sender: the highest weight that the options name.
	budgetMaxWeight = math.MaxUint32

	budgetProtocolVersion = 1
	budgetMessageHello    = 'H'
	budgetMessageDemands  = 'D'
	budgetMessageShare    = 'S'
	budgetDemandSize      = 8 + 8 + 8 + 4

	// budgetUnlinked is the limit of a process that has no share: it sends at
	// the rate of its own budget.
	budgetUnlinked = math.MaxUint64

	// A Brutal sender in a budget that waits for its pacer looks at its share
	// again after this long at most (see BrutalSender.TimeUntilSend). The share of
	// a process changes when the coordinator sends it, while its senders wait.
	budgetWake = budgetInterval / 10
)

var budgetHelloMagic = []byte("pzbudget")

// budgetLinkAccess guards the links of all budgets and their sockets.
var budgetLinkAccess sync.Mutex

// budgetLink is the connection of the budget of this process with the budget
// of other processes, over one socket.
type budgetLink struct {
	budget *SharedBudget
	path   string
	logger logger.Logger
	// sockets are the openings of the socket of the budget, under
	// budgetLinkAccess. Their paths may differ from path; see Close.
	sockets []*budgetSocket

	// limit is the share of this process in bytes per second, or budgetUnlinked.
	limit atomic.Uint64
	// warnedRate is the rate of the coordinator that the log last warned about.
	warnedRate atomic.Uint64

	access sync.Mutex
	rate   float64 // the rate this process names, in bytes per second
	// lostAt is the time since when the process waits for a share from a
	// coordinator, and zero while it has one.
	lostAt  time.Time
	lastErr string // the last error of connect, which the log has
	closed  bool
	// conn is the connection to the coordinator.
	conn net.Conn
	// listener is set while this process is the coordinator, own is its socket
	// file. Until graceUntil no process gets more than it sends at.
	listener   *net.UnixListener
	own        os.FileInfo
	graceUntil time.Time
	peers      map[*budgetPeer]struct{}

	done  chan struct{}
	group sync.WaitGroup
}

// budgetPeer is a process that the coordinator serves.
type budgetPeer struct {
	conn     net.Conn
	reported bool
	using    float64 // its share when it reported, bytes per second
	demands  []budgetDemand
}

// budgetDemand is what count senders of a process ask for, each of them: the
// demand, the rate and the weight of a member in split.
type budgetDemand struct {
	demand, asked, weight float64
	count                 uint32
}

// capacity is what the members of the budget split: the share of this process
// when the budget has a socket and a share from it, and the rate of the budget
// otherwise.
func (b *SharedBudget) capacity() float64 {
	if link := b.link.Load(); link != nil {
		if limit := link.limit.Load(); limit != budgetUnlinked {
			return float64(limit)
		}
	}
	return b.total
}

// OpenSharedBudgetSocket makes the budget with the name one budget with the
// budgets of the other processes that open the socket at path, until Close.
// budgetBPS is the rate of the budget in bytes per second; the rate of the
// process that coordinates wins. In this process the budget has the highest rate
// of the sockets that are open, as it has the highest rate of its senders.
//
// A budget has one socket. When it is open on another path already, it stays on
// that path until all that opened it there closed it, and then moves to the
// path that was opened last; so a reload that changes the path takes effect
// once the old outbound or inbound closes. Opening the socket does not fail when
// no other process can be reached; the budget then works alone, and joins the
// others when it can.
func OpenSharedBudgetSocket(name string, budgetBPS uint64, path string, log logger.Logger) (io.Closer, error) {
	if !budgetSocketSupported {
		return nil, E.New("brutal budget socket: not supported on ", runtime.GOOS)
	}
	if name == "" || budgetBPS == 0 || path == "" {
		return nil, E.New("a brutal budget socket needs a name, a rate and a path")
	}
	if log == nil {
		log = logger.NOP()
	}
	sharedBudgetAccess.Lock()
	budget := sharedBudgets[name]
	if budget == nil {
		budget = &SharedBudget{name: name}
		sharedBudgets[name] = budget
	}
	sharedBudgetAccess.Unlock()
	socket := &budgetSocket{budget: budget, path: path, rate: float64(budgetBPS), logger: log}
	budgetLinkAccess.Lock()
	defer budgetLinkAccess.Unlock()
	link := budget.link.Load()
	if link == nil {
		budget.link.Store(newBudgetLink(budget, []*budgetSocket{socket}))
		return socket, nil
	}
	if path != link.path {
		log.Warn("brutal budget ", name, ": keeps the socket ", link.path, " while it is open, and then moves to ", path)
	}
	link.sockets = append(link.sockets, socket)
	link.setRate()
	return socket, nil
}

// budgetSocket is one opening of the socket of a budget.
type budgetSocket struct {
	budget *SharedBudget
	path   string
	rate   float64 // bytes per second
	logger logger.Logger
	once   sync.Once
}

func (s *budgetSocket) Close() error {
	s.once.Do(func() {
		budgetLinkAccess.Lock()
		defer budgetLinkAccess.Unlock()
		link := s.budget.link.Load()
		link.sockets = slices.DeleteFunc(link.sockets, func(other *budgetSocket) bool { return other == s })
		switch {
		case len(link.sockets) == 0:
			s.budget.link.Store(nil)
			link.close()
		case !slices.ContainsFunc(link.sockets, func(other *budgetSocket) bool { return other.path == link.path }):
			link.close()
			s.budget.link.Store(newBudgetLink(s.budget, link.sockets))
		default:
			link.setRate()
		}
	})
	return nil
}

// newBudgetLink connects the budget over the path of the socket that was opened
// last.
func newBudgetLink(budget *SharedBudget, sockets []*budgetSocket) *budgetLink {
	last := sockets[len(sockets)-1]
	l := &budgetLink{budget: budget, path: last.path, sockets: sockets, rate: budgetSocketsRate(sockets), logger: last.logger, done: make(chan struct{})}
	l.limit.Store(budgetUnlinked)
	l.access.Lock()
	l.connect(time.Now(), nil)
	l.access.Unlock()
	l.group.Add(1)
	go l.run()
	return l
}

// setRate sets the rate of the link from its sockets, under budgetLinkAccess.
func (l *budgetLink) setRate() {
	l.access.Lock()
	l.rate = budgetSocketsRate(l.sockets)
	l.access.Unlock()
}

func budgetSocketsRate(sockets []*budgetSocket) float64 {
	var rate float64
	for _, socket := range sockets {
		rate = max(rate, socket.rate)
	}
	return rate
}

func (l *budgetLink) run() {
	defer l.group.Done()
	ticker := time.NewTicker(budgetInterval)
	defer ticker.Stop()
	for {
		select {
		case <-l.done:
			return
		case <-ticker.C:
			l.tick()
		}
	}
}

// tick makes the split of the budget of this process, and then sends its
// demands, makes the split between the processes, or looks for a coordinator.
func (l *budgetLink) tick() {
	l.budget.split(monotime.Now())
	demands := l.budget.demands()
	now := time.Now()
	l.access.Lock()
	defer l.access.Unlock()
	if l.closed {
		return
	}
	switch {
	case l.listener != nil:
		l.coordinate(now, demands)
	case l.conn != nil:
		l.conn.SetWriteDeadline(now.Add(budgetLinkWriteTimeout))
		if err := writeBudgetDemands(l.conn, l.limit.Load(), demands); err != nil {
			l.lose(now, err)
		}
	default:
		l.connect(now, demands)
	}
	if !l.lostAt.IsZero() && now.Sub(l.lostAt) >= budgetLinkFallback && l.limit.Load() != budgetUnlinked {
		l.limit.Store(budgetUnlinked)
		l.logger.Warn("brutal budget ", l.budget.name, ": no share from a coordinator on ", l.path, " for ", budgetLinkFallback,
			", sends at the full rate of its own budget until it has one again")
	}
}

// connect connects to the coordinator, or becomes the coordinator when nobody
// listens on the socket.
func (l *budgetLink) connect(now time.Time, demands []budgetDemand) {
	conn, err := net.DialTimeout("unix", l.path, budgetLinkWriteTimeout)
	if err == nil {
		conn.SetWriteDeadline(now.Add(budgetLinkWriteTimeout))
		err = writeBudgetHello(conn)
		if err == nil {
			err = writeBudgetDemands(conn, l.limit.Load(), demands)
		}
		if err == nil {
			l.conn = conn
			l.lastErr = ""
			if l.lostAt.IsZero() {
				// A process that had no share sends next to nothing until the
				// coordinator gives it one, or until budgetLinkFallback.
				l.limit.Store(0)
				l.lostAt = now
				l.logger.Info("brutal budget ", l.budget.name, ": joined the coordinator on ", l.path)
			} else {
				l.logger.Debug("brutal budget ", l.budget.name, ": connected to the coordinator on ", l.path, " again")
			}
			l.group.Add(1)
			go l.readShares(conn)
			return
		}
		conn.Close()
	}
	if isStaleBudgetSocket(err) {
		if err = l.listen(now); err == nil {
			return
		}
	}
	if message := err.Error(); message != l.lastErr {
		l.lastErr = message
		l.logger.Warn("brutal budget ", l.budget.name, ": cannot reach or open the socket ", l.path, ": ", err)
	}
}

// listen makes this process the coordinator. A socket file that is there has no
// process behind it, and is replaced.
//
// The socket is made under a name of its own and then renamed to the path, so
// the file that this process records as its own is the one it listens on. When
// two processes listen at once, the later rename wins, and the other one steps
// down at its next interval, because the file at the path is not its own.
func (l *budgetLink) listen(now time.Time) error {
	if info, err := os.Lstat(l.path); err == nil && info.Mode()&os.ModeSocket == 0 {
		return E.New(l.path, " is not a socket")
	}
	temporary := l.path + "." + strconv.FormatUint(uint64(rand.Uint32()), 16)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: temporary, Net: "unix"})
	if err != nil {
		return err
	}
	// Another process may own the path when this one closes the listener.
	listener.SetUnlinkOnClose(false)
	var own os.FileInfo
	err = os.Chmod(temporary, budgetSocketMode)
	if err == nil {
		own, err = os.Lstat(temporary)
	}
	if err == nil {
		err = os.Rename(temporary, l.path)
	}
	if err != nil {
		listener.Close()
		os.Remove(temporary)
		return err
	}
	l.listener, l.own, l.graceUntil = listener, own, now.Add(budgetLinkGrace)
	l.peers = make(map[*budgetPeer]struct{})
	l.lastErr = ""
	if l.lostAt.IsZero() {
		l.logger.Info("brutal budget ", l.budget.name, ": coordinates the budget on ", l.path)
	} else {
		l.logger.Info("brutal budget ", l.budget.name, ": took over as the coordinator on ", l.path)
	}
	l.lostAt = time.Time{}
	l.group.Add(1)
	go l.accept(listener)
	return nil
}

// lose closes the connection to the coordinator. The process keeps its share.
func (l *budgetLink) lose(now time.Time, err error) {
	l.conn.Close()
	l.conn = nil
	if l.lostAt.IsZero() {
		l.lostAt = now
		l.logger.Warn("brutal budget ", l.budget.name, ": lost the coordinator on ", l.path, ": ", err,
			"; keeps its last share of ", l.limit.Load(), " B/s for ", budgetLinkFallback, " at most")
	}
}

// stepDown makes this process stop being the coordinator. It keeps its share.
func (l *budgetLink) stepDown(now time.Time, reason string) {
	l.listener.Close()
	for peer := range l.peers {
		peer.conn.Close()
	}
	l.listener, l.own, l.peers = nil, nil, nil
	l.lostAt = now
	l.logger.Warn("brutal budget ", l.budget.name, ": stops coordinating on ", l.path, ": ", reason,
		"; keeps its last share of ", l.limit.Load(), " B/s for ", budgetLinkFallback, " at most")
}

func (l *budgetLink) close() {
	l.access.Lock()
	l.closed = true
	close(l.done)
	if l.listener != nil {
		l.listener.Close()
		if info, err := os.Lstat(l.path); err == nil && os.SameFile(info, l.own) {
			os.Remove(l.path)
		}
		for peer := range l.peers {
			peer.conn.Close()
		}
		l.listener, l.own, l.peers = nil, nil, nil
	}
	if l.conn != nil {
		l.conn.Close()
		l.conn = nil
	}
	l.access.Unlock()
	l.group.Wait()
}

// apply sets the share of this process.
func (l *budgetLink) apply(share float64) {
	l.limit.Store(uint64(share))
	l.budget.lower(share)
}

// readShares reads the shares that the coordinator sends on conn.
func (l *budgetLink) readShares(conn net.Conn) {
	defer l.group.Done()
	reader := bufio.NewReader(conn)
	var err error
	for {
		conn.SetReadDeadline(time.Now().Add(budgetLinkTimeout))
		var (
			kind        byte
			payload     []byte
			rate, share uint64
		)
		kind, payload, err = readBudgetMessage(reader)
		if err == nil {
			rate, share, err = decodeBudgetShare(kind, payload)
		}
		if err != nil {
			break
		}
		l.access.Lock()
		if l.conn != conn {
			l.access.Unlock()
			return
		}
		if !l.lostAt.IsZero() {
			l.lostAt = time.Time{}
			l.logger.Info("brutal budget ", l.budget.name, ": has a share from the coordinator on ", l.path)
		}
		if float64(rate) != l.rate && l.warnedRate.Swap(rate) != rate {
			l.logger.Warn("brutal budget ", l.budget.name, ": this process names a rate of ", uint64(l.rate),
				" B/s and the coordinator on ", l.path, " ", rate, " B/s, the budget takes the rate of the coordinator")
		}
		l.apply(float64(share))
		l.access.Unlock()
	}
	l.access.Lock()
	if l.conn == conn {
		l.lose(time.Now(), err)
	}
	l.access.Unlock()
}

func (l *budgetLink) accept(listener *net.UnixListener) {
	defer l.group.Done()
	for {
		conn, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(budgetInterval)
			continue
		}
		l.access.Lock()
		if l.listener != listener || len(l.peers) >= budgetMaxPeers {
			l.access.Unlock()
			conn.Close()
			continue
		}
		peer := &budgetPeer{conn: conn}
		l.peers[peer] = struct{}{}
		l.group.Add(1)
		go l.readDemands(peer)
		l.access.Unlock()
	}
}

// readDemands reads the hello and then the demands of a peer, and drops the peer
// when it sends anything else or nothing for budgetLinkTimeout.
func (l *budgetLink) readDemands(peer *budgetPeer) {
	defer l.group.Done()
	reader := bufio.NewReader(peer.conn)
	peer.conn.SetReadDeadline(time.Now().Add(budgetLinkTimeout))
	kind, payload, err := readBudgetMessage(reader)
	if err == nil {
		err = decodeBudgetHello(kind, payload)
	}
	for err == nil {
		peer.conn.SetReadDeadline(time.Now().Add(budgetLinkTimeout))
		kind, payload, err = readBudgetMessage(reader)
		if err != nil {
			break
		}
		var (
			using   float64
			demands []budgetDemand
		)
		using, demands, err = decodeBudgetDemands(kind, payload)
		if err != nil {
			break
		}
		l.access.Lock()
		peer.reported, peer.using, peer.demands = true, using, demands
		l.access.Unlock()
	}
	l.access.Lock()
	defer l.access.Unlock()
	if _, found := l.peers[peer]; !found {
		return
	}
	delete(l.peers, peer)
	peer.conn.Close()
	if peer.reported {
		// The process may keep its share and connect again: its share stays
		// out of the split until it reports what it sends at.
		l.graceUntil = time.Now().Add(budgetLinkGrace)
	}
	if errors.Is(err, io.EOF) {
		l.logger.Info("brutal budget ", l.budget.name, ": a process left the budget on ", l.path)
	} else {
		l.logger.Warn("brutal budget ", l.budget.name, ": dropped a process on ", l.path, ": ", err)
	}
}

// coordinate splits the rate between the processes, and sends each its share.
func (l *budgetLink) coordinate(now time.Time, own []budgetDemand) {
	if info, err := os.Lstat(l.path); err != nil || !os.SameFile(info, l.own) {
		l.stepDown(now, "another process replaced or removed its socket")
		return
	}
	peers := make([]*budgetPeer, 0, len(l.peers))
	groups := [][]budgetDemand{own}
	using := []float64{float64(l.limit.Load())}
	for peer := range l.peers {
		if peer.reported {
			peers = append(peers, peer)
			groups = append(groups, peer.demands)
			using = append(using, peer.using)
		}
	}
	shares := shareAcross(l.rate, groups)
	if now.Before(l.graceUntil) {
		for i := range shares {
			shares[i] = min(shares[i], using[i])
		}
	}
	l.apply(shares[0])
	for i, peer := range peers {
		peer.conn.SetWriteDeadline(now.Add(budgetLinkWriteTimeout))
		if err := writeBudgetShare(peer.conn, uint64(l.rate), uint64(shares[i+1])); err != nil {
			// readDemands drops the peer.
			peer.conn.Close()
		}
	}
}

// lower makes the shares of the members smaller in the same proportion when
// together they are above the capacity. A larger capacity reaches them at the
// next split, which measures each member against the share it had.
func (b *SharedBudget) lower(capacity float64) {
	b.access.Lock()
	defer b.access.Unlock()
	var shares float64
	for _, member := range b.members {
		shares += float64(member.share.Load())
	}
	if shares > capacity {
		scale := capacity / shares
		for _, member := range b.members {
			member.share.Store(uint64(float64(member.share.Load()) * scale))
		}
	}
}

// demands are the demands of the members from the last split.
func (b *SharedBudget) demands() []budgetDemand {
	b.access.Lock()
	demands := make([]budgetDemand, 0, len(b.members))
	for _, member := range b.members {
		demands = append(demands, budgetDemand{demand: member.demand, asked: member.asked, weight: member.weight, count: 1})
	}
	b.access.Unlock()
	return compactBudgetDemands(demands)
}

// compactBudgetDemands merges equal demands into one with their count. When
// there are more than budgetMaxDemands left, it merges neighbouring demands,
// from the lowest for the weight up, into their mean, which keeps the sums of
// the demands and of the weights and makes the split between the processes
// less exact.
func compactBudgetDemands(demands []budgetDemand) []budgetDemand {
	slices.SortFunc(demands, func(x, y budgetDemand) int {
		return cmp.Or(cmp.Compare(x.demand/x.weight, y.demand/y.weight), cmp.Compare(x.asked, y.asked), cmp.Compare(x.weight, y.weight))
	})
	merged := demands[:0]
	for _, demand := range demands {
		if n := len(merged); n > 0 && merged[n-1].demand == demand.demand && merged[n-1].asked == demand.asked &&
			merged[n-1].weight == demand.weight {
			merged[n-1].count += demand.count
		} else {
			merged = append(merged, demand)
		}
	}
	if len(merged) <= budgetMaxDemands {
		return merged
	}
	size := (len(merged) + budgetMaxDemands - 1) / budgetMaxDemands
	means := merged[:0]
	for start := 0; start < len(merged); start += size {
		var mean budgetDemand
		for _, demand := range merged[start:min(start+size, len(merged))] {
			mean.demand += demand.demand * float64(demand.count)
			mean.asked += demand.asked * float64(demand.count)
			mean.weight += demand.weight * float64(demand.count)
			mean.count += demand.count
		}
		mean.demand /= float64(mean.count)
		mean.asked /= float64(mean.count)
		mean.weight /= float64(mean.count)
		means = append(means, mean)
	}
	return means
}

// shareAcross splits the rate between the senders of all processes as split
// does between the members of one budget, weighted max-min fair by demand, and
// gives the sum of the shares of the senders of each process. What no sender
// asks for goes to the processes in equal parts, so that a sender that starts in
// any of them starts at once.
func shareAcross(rate float64, processes [][]budgetDemand) []float64 {
	type sender struct {
		budgetDemand
		process int
		next    float64
	}
	var (
		senders []sender
		weights float64
	)
	for process, demands := range processes {
		for _, demand := range demands {
			senders = append(senders, sender{budgetDemand: demand, process: process})
			weights += demand.weight * float64(demand.count)
		}
	}
	// The demands, from the lowest for the weight up: each sender gets its
	// demand, or its weighted part of what is left if that is less.
	slices.SortFunc(senders, func(x, y sender) int {
		return cmp.Compare(x.demand/x.weight, y.demand/y.weight)
	})
	left, unserved := rate, weights
	for i := range senders {
		sender := &senders[i]
		sender.next = min(sender.demand, left*sender.weight/unserved)
		left -= sender.next * float64(sender.count)
		unserved -= sender.weight * float64(sender.count)
	}
	if left > 1 {
		slices.SortFunc(senders, func(x, y sender) int {
			return cmp.Compare((x.asked-x.next)/x.weight, (y.asked-y.next)/y.weight)
		})
		unserved = weights
		for i := range senders {
			sender := &senders[i]
			extra := max(0, min(sender.asked-sender.next, left*sender.weight/unserved))
			sender.next += extra
			left -= extra * float64(sender.count)
			unserved -= sender.weight * float64(sender.count)
		}
	}
	shares := make([]float64, len(processes))
	for _, sender := range senders {
		shares[sender.process] += sender.next * float64(sender.count)
	}
	if left > 1 {
		for i := range shares {
			shares[i] += left / float64(len(shares))
		}
	}
	return shares
}

// A message is a byte of its kind, two bytes of the length of its payload, and
// the payload. Numbers are big-endian, rates are in bytes per second.
//
//   - hello, from a process to the coordinator, first: budgetHelloMagic and the
//     version of the protocol in one byte.
//   - demands, from a process to the coordinator, every interval: its share, and
//     then for each demand the demand, the rate, the weight and the count of its
//     senders, in 8, 8, 8 and 4 bytes. The weight is a float64 (IEEE 754
//     binary64), because a merged demand has the mean weight of its senders.
//   - share, from the coordinator to a process, every interval: the rate of the
//     budget and the share of the process.
func writeBudgetMessage(w io.Writer, kind byte, payload []byte) error {
	message := make([]byte, 3, 3+len(payload))
	message[0] = kind
	binary.BigEndian.PutUint16(message[1:], uint16(len(payload)))
	_, err := w.Write(append(message, payload...))
	return err
}

func readBudgetMessage(reader *bufio.Reader) (byte, []byte, error) {
	var header [3]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, binary.BigEndian.Uint16(header[1:]))
	if _, err := io.ReadFull(reader, payload); err != nil {
		return 0, nil, err
	}
	return header[0], payload, nil
}

func writeBudgetHello(w io.Writer) error {
	return writeBudgetMessage(w, budgetMessageHello, append(slices.Clone(budgetHelloMagic), budgetProtocolVersion))
}

func decodeBudgetHello(kind byte, payload []byte) error {
	if kind != budgetMessageHello || len(payload) != len(budgetHelloMagic)+1 || !bytes.HasPrefix(payload, budgetHelloMagic) {
		return E.New("not a hello of the budget protocol")
	}
	if version := payload[len(budgetHelloMagic)]; version != budgetProtocolVersion {
		return E.New("version ", version, " of the budget protocol, this process speaks ", budgetProtocolVersion)
	}
	return nil
}

func writeBudgetDemands(w io.Writer, using uint64, demands []budgetDemand) error {
	payload := binary.BigEndian.AppendUint64(make([]byte, 0, 8+budgetDemandSize*len(demands)), using)
	for _, demand := range demands {
		payload = binary.BigEndian.AppendUint64(payload, uint64(demand.demand))
		payload = binary.BigEndian.AppendUint64(payload, uint64(demand.asked))
		payload = binary.BigEndian.AppendUint64(payload, math.Float64bits(demand.weight))
		payload = binary.BigEndian.AppendUint32(payload, demand.count)
	}
	return writeBudgetMessage(w, budgetMessageDemands, payload)
}

func decodeBudgetDemands(kind byte, payload []byte) (float64, []budgetDemand, error) {
	if kind != budgetMessageDemands {
		return 0, nil, E.New("a message of kind ", kind, " where demands were expected")
	}
	if len(payload) < 8 || (len(payload)-8)%budgetDemandSize != 0 || (len(payload)-8)/budgetDemandSize > budgetMaxDemands {
		return 0, nil, E.New("demands of ", len(payload), " bytes")
	}
	using := float64(binary.BigEndian.Uint64(payload))
	demands := make([]budgetDemand, 0, (len(payload)-8)/budgetDemandSize)
	for data := payload[8:]; len(data) > 0; data = data[budgetDemandSize:] {
		demand := budgetDemand{
			demand: float64(binary.BigEndian.Uint64(data)),
			asked:  float64(binary.BigEndian.Uint64(data[8:])),
			weight: math.Float64frombits(binary.BigEndian.Uint64(data[16:])),
			count:  binary.BigEndian.Uint32(data[24:]),
		}
		if demand.count == 0 || demand.count > budgetMaxCount {
			return 0, nil, E.New("a demand of ", demand.count, " senders")
		}
		// The negation also refuses NaN.
		if !(demand.weight >= 1 && demand.weight <= budgetMaxWeight) {
			return 0, nil, E.New("a demand of weight ", demand.weight)
		}
		demand.demand = min(demand.demand, demand.asked)
		demands = append(demands, demand)
	}
	return using, demands, nil
}

func writeBudgetShare(w io.Writer, rate, share uint64) error {
	return writeBudgetMessage(w, budgetMessageShare, binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, rate), share))
}

func decodeBudgetShare(kind byte, payload []byte) (rate, share uint64, err error) {
	if kind != budgetMessageShare || len(payload) != 16 {
		return 0, 0, E.New("not a share of the budget protocol")
	}
	rate, share = binary.BigEndian.Uint64(payload), binary.BigEndian.Uint64(payload[8:])
	if share > rate {
		return 0, 0, E.New("a share of ", share, " B/s in a budget of ", rate, " B/s")
	}
	return rate, share, nil
}
