//go:build unix

package congestion

import (
	"bufio"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing/common/logger"
)

// The split between processes with known demands: each process gets what its
// senders get in one budget.
func TestShareAcrossIsOneBudget(t *testing.T) {
	t.Parallel()
	const rate = 190.0
	busy := budgetDemand{demand: 1000, asked: 1000, weight: 1, count: 1}
	for _, test := range []struct {
		name      string
		processes [][]budgetDemand
		want      []float64
	}{
		{"one sender and three", [][]budgetDemand{{busy}, {busy, busy, busy}}, []float64{47.5, 142.5}},
		{"counts", [][]budgetDemand{{busy}, {{demand: 1000, asked: 1000, weight: 1, count: 3}}}, []float64{47.5, 142.5}},
		// The rates of TestBudgetOwnRates: 20, 40, 65 and 65.
		{"own rates", [][]budgetDemand{{{20, 20, 1, 1}, {190, 190, 1, 1}}, {{40, 40, 1, 1}, {190, 190, 1, 1}}}, []float64{85, 105}},
		// An idle process keeps its demand, the busy one has the rest.
		{"idle", [][]budgetDemand{{busy}, {{demand: 2, asked: 190, weight: 1, count: 2}}}, []float64{186, 4}},
		// Nobody asks for the whole rate: the rest goes to the processes in equal parts.
		{"slack", [][]budgetDemand{{{10, 10, 1, 1}}, {{20, 20, 1, 1}}, nil}, []float64{10 + 160.0/3, 20 + 160.0/3, 160.0 / 3}},
		{"nobody", [][]budgetDemand{nil, nil}, []float64{95, 95}},
		// Busy senders of weights 3 and 1 in two processes: 3/4 and 1/4.
		{"weights", [][]budgetDemand{{{1000, 1000, 3, 1}}, {busy}}, []float64{142.5, 47.5}},
		// Weights 4 in one process and 1, 1, 1 in the other: 4/7 and 3/7.
		{"weights and counts", [][]budgetDemand{{{1000, 1000, 4, 1}}, {{1000, 1000, 1, 3}}}, []float64{190 * 4.0 / 7, 190 * 3.0 / 7}},
		// A sender of weight 4 that asks for less than its part keeps its demand,
		// and the senders of weight 1 share the rest.
		{"light weight", [][]budgetDemand{{{19, 19, 4, 1}}, {{1000, 1000, 1, 2}}}, []float64{19, 171}},
		// Weights 2 and 1 in each process: the demands per unit of weight are
		// filled from the lowest up, across the processes. 40 for the sender of
		// weight 2 that asks for 40, and 150 for the others in parts of 2, 1, 1:
		// 75, 37.5, 37.5.
		{"weights across", [][]budgetDemand{{{40, 40, 2, 1}, {1000, 1000, 1, 1}}, {{1000, 1000, 2, 1}, {1000, 1000, 1, 1}}}, []float64{77.5, 112.5}},
	} {
		shares := shareAcross(rate, test.processes)
		var sum float64
		for i, share := range shares {
			sum += share
			if share < test.want[i]-1e-9 || share > test.want[i]+1e-9 {
				t.Errorf("%s: process %d has %.3f, want %.3f", test.name, i, share, test.want[i])
			}
		}
		if sum > rate+1e-9 {
			t.Errorf("%s: the shares are %.3f together, above the rate of %.0f", test.name, sum, rate)
		}
	}
}

func TestCompactBudgetDemands(t *testing.T) {
	t.Parallel()
	demands := compactBudgetDemands([]budgetDemand{{5, 9, 1, 1}, {1, 9, 1, 1}, {5, 9, 1, 1}, {5, 8, 1, 1}, {1, 9, 1, 2}})
	want := []budgetDemand{{1, 9, 1, 3}, {5, 8, 1, 1}, {5, 9, 1, 2}}
	if fmt.Sprint(demands) != fmt.Sprint(want) {
		t.Errorf("merged %v, want %v", demands, want)
	}
	weighted := compactBudgetDemands([]budgetDemand{{5, 9, 2, 1}, {5, 9, 1, 1}, {5, 9, 2, 1}, {6, 9, 3, 1}})
	wantWeighted := []budgetDemand{{6, 9, 3, 1}, {5, 9, 2, 2}, {5, 9, 1, 1}}
	if fmt.Sprint(weighted) != fmt.Sprint(wantWeighted) {
		t.Errorf("merged %v, want %v, by demand for the weight", weighted, wantWeighted)
	}
	many := make([]budgetDemand, 3*budgetMaxDemands+5)
	var demanded, weights float64
	for i := range many {
		many[i] = budgetDemand{demand: float64(i), asked: float64(2 * i), weight: float64(1 + i%3), count: 1}
		demanded += float64(i)
		weights += many[i].weight
	}
	demands = compactBudgetDemands(many)
	if len(demands) > budgetMaxDemands {
		t.Fatalf("%d demands after the merge, want %d at most", len(demands), budgetMaxDemands)
	}
	var count uint32
	var sum, weightSum float64
	for _, demand := range demands {
		count += demand.count
		sum += demand.demand * float64(demand.count)
		weightSum += demand.weight * float64(demand.count)
	}
	if count != uint32(len(many)) || sum < demanded-1e-6 || sum > demanded+1e-6 || weightSum < weights-1e-6 || weightSum > weights+1e-6 {
		t.Errorf("the merge has %d senders, demands of %.0f and weights of %.0f together, want %d, %.0f and %.0f",
			count, sum, weightSum, len(many), demanded, weights)
	}
}

func TestBudgetMessages(t *testing.T) {
	t.Parallel()
	var buffer strings.Builder
	demands := []budgetDemand{{100, 200, 2.5, 1}, {300, 300, 1, 7}}
	if writeBudgetHello(&buffer) != nil || writeBudgetDemands(&buffer, 1234, demands) != nil || writeBudgetShare(&buffer, 5000, 4000) != nil {
		t.Fatal("cannot write")
	}
	reader := bufio.NewReader(strings.NewReader(buffer.String()))
	kind, payload, err := readBudgetMessage(reader)
	if err != nil || decodeBudgetHello(kind, payload) != nil {
		t.Fatal("hello:", err)
	}
	kind, payload, _ = readBudgetMessage(reader)
	using, decoded, err := decodeBudgetDemands(kind, payload)
	if err != nil || using != 1234 || fmt.Sprint(decoded) != fmt.Sprint(demands) {
		t.Fatalf("demands: %v %v %v", using, decoded, err)
	}
	kind, payload, _ = readBudgetMessage(reader)
	if rate, share, err := decodeBudgetShare(kind, payload); err != nil || rate != 5000 || share != 4000 {
		t.Fatalf("share: %d %d %v", rate, share, err)
	}

	weightedMessage := func(weight float64, count uint32) []byte {
		var message strings.Builder
		writeBudgetDemands(&message, 0, []budgetDemand{{1, 1, weight, count}})
		return []byte(message.String())[3:]
	}
	demandsMessage := func(count uint32) []byte { return weightedMessage(1, count) }
	if decodeBudgetHello(budgetMessageHello, []byte("pzbudgeX\x01")) == nil ||
		decodeBudgetHello(budgetMessageHello, []byte("pzbudget\x02")) == nil ||
		decodeBudgetHello(budgetMessageDemands, []byte("pzbudget\x01")) == nil {
		t.Error("a wrong hello is taken")
	}
	if _, _, err := decodeBudgetDemands(budgetMessageDemands, make([]byte, 9)); err == nil {
		t.Error("demands of a wrong length are taken")
	}
	if _, _, err := decodeBudgetDemands(budgetMessageDemands, make([]byte, 8+budgetDemandSize*(budgetMaxDemands+1))); err == nil {
		t.Error("too many demands are taken")
	}
	if _, _, err := decodeBudgetDemands(budgetMessageDemands, demandsMessage(0)); err == nil {
		t.Error("a demand of no senders is taken")
	}
	for _, weight := range []float64{0, 0.5, math.NaN(), math.Inf(1), budgetMaxWeight + 1} {
		if _, _, err := decodeBudgetDemands(budgetMessageDemands, weightedMessage(weight, 1)); err == nil {
			t.Errorf("a demand of weight %v is taken", weight)
		}
	}
	if _, _, err := decodeBudgetDemands(budgetMessageShare, demandsMessage(1)); err == nil {
		t.Error("demands of another kind are taken")
	}
	var share strings.Builder
	writeBudgetShare(&share, 1000, 1001)
	if _, _, err := decodeBudgetShare(budgetMessageShare, []byte(share.String())[3:]); err == nil {
		t.Error("a share above the rate is taken")
	}
}

// The tests below run budgets that share a socket in this process, on the real
// clock: each budget stands for a process.

const testSocketRate = 8 * simMbit

// testSocketPath is a socket in a directory of its own, with a short path: the
// path of a Unix socket has a limit of about a hundred bytes.
func testSocketPath(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("", "budget")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	return filepath.Join(directory, "budget.sock")
}

// recordLogger keeps the messages of Info and Warn.
type recordLogger struct {
	logger.Logger
	access   sync.Mutex
	messages []string
}

func newRecordLogger() *recordLogger { return &recordLogger{Logger: logger.NOP()} }

func (l *recordLogger) Info(args ...any) { l.record("info: ", args) }

func (l *recordLogger) Warn(args ...any) { l.record("warn: ", args) }

func (l *recordLogger) record(level string, args []any) {
	l.access.Lock()
	defer l.access.Unlock()
	l.messages = append(l.messages, level+fmt.Sprint(args...))
}

// has tells if a message starts with the level and contains the text.
func (l *recordLogger) has(level, text string) bool {
	return l.count(level, text) > 0
}

// count gives the number of messages that start with the level and contain the
// text.
func (l *recordLogger) count(level, text string) int {
	l.access.Lock()
	defer l.access.Unlock()
	var count int
	for _, message := range l.messages {
		if strings.HasPrefix(message, level+": ") && strings.Contains(message, text) {
			count++
		}
	}
	return count
}

// openTestSocket opens the socket for the budget, and closes it at the end of
// the test.
func openTestSocket(t *testing.T, name, path string, rate float64, log logger.Logger) *budgetSocket {
	t.Helper()
	closer, err := OpenSharedBudgetSocket(name, uint64(rate), path, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closer.Close() })
	return closer.(*budgetSocket)
}

// link is the link of the budget of the socket now.
func (s *budgetSocket) link() *budgetLink {
	return s.budget.link.Load()
}

func (s *budgetSocket) coordinates() bool {
	s.link().access.Lock()
	defer s.link().access.Unlock()
	return s.link().listener != nil
}

func (s *budgetSocket) hasShare() bool {
	s.link().access.Lock()
	defer s.link().access.Unlock()
	return s.link().lostAt.IsZero() && s.link().limit.Load() != budgetUnlinked
}

func (s *budgetSocket) peers() int {
	s.link().access.Lock()
	defer s.link().access.Unlock()
	return len(s.link().peers)
}

// waitFor waits until the condition holds, for at most the time.
func waitFor(t *testing.T, within time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("not within %v: %s", within, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A realtimeLane is a sender that always has data, on a path without loss
// that acknowledges every packet one round trip later.
type realtimeLane struct {
	sender   *BrutalSender
	inFlight []monotime.Time
	number   congestion.PacketNumber
	sent     atomic.Uint64
	stopped  atomic.Bool
}

type realtimeLanes struct {
	lanes []*realtimeLane
	stop  chan struct{}
	done  chan struct{}
}

const realtimeRTT = 20 * time.Millisecond

// startRealtimeLanes starts one lane for each budget name, all in one goroutine.
func startRealtimeLanes(t *testing.T, budgets ...string) *realtimeLanes {
	t.Helper()
	return startWeightedRealtimeLanes(t, budgets, nil)
}

// startWeightedRealtimeLanes starts one lane for each budget name, with the
// weight of the same index (one without), all in one goroutine.
func startWeightedRealtimeLanes(t *testing.T, budgets []string, weights []uint32) *realtimeLanes {
	t.Helper()
	lanes := &realtimeLanes{stop: make(chan struct{}), done: make(chan struct{})}
	for i, name := range budgets {
		var weight uint32
		if i < len(weights) {
			weight = weights[i]
		}
		sender := NewBrutalSenderWithOptions(uint64(testSocketRate), simPacketSize,
			BrutalOptions{Budget: name, BudgetBPS: uint64(testSocketRate), BudgetWeight: weight})
		sender.SetRTTStatsProvider(&simRTTStats{smoothed: realtimeRTT})
		lanes.lanes = append(lanes.lanes, &realtimeLane{sender: sender})
	}
	go lanes.run()
	t.Cleanup(func() {
		close(lanes.stop)
		<-lanes.done
	})
	return lanes
}

func (r *realtimeLanes) run() {
	defer close(r.done)
	defer func() {
		for _, lane := range r.lanes {
			lane.sender.Close()
		}
	}()
	var acked []congestion.AckedPacketInfo
	for {
		select {
		case <-r.stop:
			return
		default:
		}
		now := monotime.Now()
		for _, lane := range r.lanes {
			if lane.stopped.Load() {
				continue
			}
			acked = acked[:0]
			for len(lane.inFlight) > 0 && lane.inFlight[0].Add(realtimeRTT) <= now {
				acked = append(acked, congestion.AckedPacketInfo{BytesAcked: simPacketSize, SentTime: lane.inFlight[0]})
				lane.inFlight = lane.inFlight[1:]
			}
			if len(acked) > 0 {
				lane.sender.OnCongestionEventEx(0, now, acked, nil)
			}
			for lane.sender.CanSend(congestion.ByteCount(len(lane.inFlight))*simPacketSize) && lane.sender.HasPacingBudget(now) {
				lane.sender.OnPacketSent(now, 0, lane.number, simPacketSize, true)
				lane.number++
				lane.inFlight = append(lane.inFlight, now)
				lane.sent.Add(uint64(simPacketSize))
			}
		}
		time.Sleep(200 * time.Microsecond)
	}
}

// stopLane stops a lane: it sends nothing more.
func (r *realtimeLanes) stopLane(i int) {
	r.lanes[i].stopped.Store(true)
}

// measure gives what each lane sent in the time, in bytes per second.
func (r *realtimeLanes) measure(duration time.Duration) []float64 {
	before := make([]uint64, len(r.lanes))
	for i, lane := range r.lanes {
		before[i] = lane.sent.Load()
	}
	started := time.Now()
	time.Sleep(duration)
	elapsed := time.Since(started).Seconds()
	rates := make([]float64, len(r.lanes))
	for i, lane := range r.lanes {
		rates[i] = float64(lane.sent.Load()-before[i]) / elapsed
	}
	return rates
}

func requireRates(t *testing.T, what string, rates []float64, want []float64) {
	t.Helper()
	var sum float64
	for i, rate := range rates {
		sum += rate
		if want[i] >= 0 && (rate < 0.75*want[i] || rate > 1.25*want[i]) {
			t.Errorf("%s: lane %d sent %.2f Mbit/s, want %.2f", what, i, simMbits(rate), simMbits(want[i]))
		}
	}
	t.Logf("%s: lanes %s Mbit/s, together %.2f of %.2f", what, formatMbits(rates), simMbits(sum), simMbits(testSocketRate))
	if sum > 1.05*testSocketRate {
		t.Errorf("%s: the lanes sent %.2f Mbit/s together, above the budget of %.2f", what, simMbits(sum), simMbits(testSocketRate))
	}
}

func formatMbits(rates []float64) string {
	parts := make([]string, len(rates))
	for i, rate := range rates {
		parts[i] = fmt.Sprintf("%.2f", simMbits(rate))
	}
	return strings.Join(parts, ", ")
}

// Two budgets on one socket split one rate between their senders as one budget
// would: one sender in one of them and three in the other have a quarter each,
// not a half for the one and a sixth for each of the three.
func TestBudgetSocketSplitsOneRate(t *testing.T) {
	t.Parallel()
	path := testSocketPath(t)
	first, second := testBudgetName(t), testBudgetName(t)
	coordinator := openTestSocket(t, first, path, testSocketRate, nil)
	peer := openTestSocket(t, second, path, testSocketRate, nil)
	if !coordinator.coordinates() || peer.coordinates() {
		t.Fatal("the first budget that opens the socket is not the coordinator")
	}
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != budgetSocketMode {
		t.Fatalf("the socket is %v, %v, want the mode %o", info, err, budgetSocketMode)
	}
	lanes := startRealtimeLanes(t, first, second, second, second)
	waitFor(t, time.Second, "the peer has a share", peer.hasShare)
	time.Sleep(time.Second)
	quarter := testSocketRate / 4
	requireRates(t, "1+3 senders", lanes.measure(2*time.Second), []float64{quarter, quarter, quarter, quarter})
}

// Two budgets on one socket split one rate by the weights of their senders, as
// one budget would: a sender of weight 1 in the coordinator and one of weight 3
// in the other process have a quarter and three quarters, not a half each. The
// weight of the sender of the peer reaches the coordinator in its demands.
func TestBudgetSocketSplitsByWeight(t *testing.T) {
	t.Parallel()
	path := testSocketPath(t)
	first, second := testBudgetName(t), testBudgetName(t)
	openTestSocket(t, first, path, testSocketRate, nil)
	peer := openTestSocket(t, second, path, testSocketRate, nil)
	lanes := startWeightedRealtimeLanes(t, []string{first, second}, []uint32{1, 3})
	waitFor(t, time.Second, "the peer has a share", peer.hasShare)
	time.Sleep(time.Second)
	requireRates(t, "weights 1 and 3", lanes.measure(2*time.Second), []float64{testSocketRate / 4, 3 * testSocketRate / 4})
}

// The coordinator ends: another process takes over within a few intervals, the
// others keep their shares meanwhile, and the two that stay split the budget.
func TestBudgetSocketTakeover(t *testing.T) {
	t.Parallel()
	path := testSocketPath(t)
	names := []string{testBudgetName(t), testBudgetName(t), testBudgetName(t)}
	log := newRecordLogger()
	sockets := make([]*budgetSocket, len(names))
	for i, name := range names {
		sockets[i] = openTestSocket(t, name, path, testSocketRate, log)
	}
	lanes := startRealtimeLanes(t, names...)
	waitFor(t, time.Second, "the peers have shares", func() bool { return sockets[1].hasShare() && sockets[2].hasShare() })
	time.Sleep(time.Second)
	third := testSocketRate / 3
	requireRates(t, "3 processes", lanes.measure(time.Second), []float64{third, third, third})

	var (
		highest atomic.Uint64
		stop    = make(chan struct{})
		watched = make(chan struct{})
	)
	// The shares of the two that stay, together, from the end of the
	// coordinator to the end of the test.
	go func() {
		defer close(watched)
		for {
			select {
			case <-stop:
				return
			default:
			}
			var sum uint64
			for _, socket := range sockets[1:] {
				limit := socket.link().limit.Load()
				if limit == budgetUnlinked {
					sum = budgetUnlinked
					break
				}
				sum += limit
			}
			if sum > highest.Load() {
				highest.Store(sum)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	lanes.stopLane(0)
	sockets[0].Close()
	started := time.Now()
	waitFor(t, 10*budgetInterval, "another process coordinates", func() bool { return sockets[1].coordinates() || sockets[2].coordinates() })
	t.Logf("a new coordinator after %v", time.Since(started))
	waitFor(t, 10*budgetInterval, "the other process has a share from the new coordinator", func() bool {
		return sockets[1].hasShare() && sockets[2].hasShare()
	})
	time.Sleep(time.Second)
	half := testSocketRate / 2
	requireRates(t, "2 processes after the takeover", lanes.measure(time.Second), []float64{-1, half, half})
	close(stop)
	<-watched
	if sum := highest.Load(); float64(sum) > testSocketRate+2 {
		t.Errorf("the shares of the two processes were %d B/s together after the coordinator ended, above the budget of %.0f", sum, testSocketRate)
	}
	if !log.has("warn", "lost the coordinator") || !log.has("info", "took over as the coordinator") {
		t.Errorf("the log has no loss or no takeover: %v", log.messages)
	}
}

// A coordinator that stops sending shares: the process keeps its last share,
// and sends at the full rate of its own budget after budgetLinkFallback.
func TestBudgetSocketFallback(t *testing.T) {
	t.Parallel()
	path := testSocketPath(t)
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	const share = testSocketRate / 5
	go func() {
		first := true
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if first {
				first = false
				writeBudgetShare(conn, uint64(testSocketRate), uint64(share))
			}
			// The coordinator hangs: it reads, and sends nothing more.
			go func() {
				defer conn.Close()
				buffer := make([]byte, 4096)
				for {
					if _, err := conn.Read(buffer); err != nil {
						return
					}
				}
			}()
		}
	}()
	name := testBudgetName(t)
	log := newRecordLogger()
	socket := openTestSocket(t, name, path, testSocketRate, log)
	member := joinSharedBudget(name, uint64(testSocketRate), 1, uint64(testSocketRate), nil)
	t.Cleanup(member.leave)
	waitFor(t, time.Second, "a share", socket.hasShare)
	budget := socket.link().budget
	if capacity := budget.capacity(); capacity != share {
		t.Fatalf("the capacity is %.0f B/s, want the share of %.0f", capacity, share)
	}
	waitFor(t, budgetLinkTimeout+5*budgetInterval, "the loss of the coordinator", func() bool { return !socket.hasShare() })
	lost := time.Now()
	for time.Since(lost) < budgetLinkFallback-5*budgetInterval {
		if capacity := budget.capacity(); capacity != share {
			t.Fatalf("the capacity is %.0f B/s %v after the loss, want the last share of %.0f", capacity, time.Since(lost), share)
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitFor(t, 10*budgetInterval, "the full rate", func() bool { return budget.capacity() == testSocketRate })
	if !log.has("warn", "lost the coordinator") || !log.has("warn", "full rate of its own budget") {
		t.Errorf("the log does not say it: %v", log.messages)
	}
}

// Peers that send garbage are dropped, and the coordinator and the other
// process go on as before.
func TestBudgetSocketGarbage(t *testing.T) {
	t.Parallel()
	path := testSocketPath(t)
	first, second := testBudgetName(t), testBudgetName(t)
	log := newRecordLogger()
	coordinator := openTestSocket(t, first, path, testSocketRate, log)
	peer := openTestSocket(t, second, path, testSocketRate, nil)
	for _, name := range []string{first, second} {
		member := joinSharedBudget(name, uint64(testSocketRate), 1, uint64(testSocketRate), nil)
		t.Cleanup(member.leave)
	}
	waitFor(t, time.Second, "the peer has a share", peer.hasShare)

	var demands strings.Builder
	writeBudgetHello(&demands)
	writeBudgetMessage(&demands, budgetMessageDemands, make([]byte, 8+budgetDemandSize)) // a demand of no senders
	garbage := []string{
		"GET / HTTP/1.1\r\nHost: budget\r\n\r\n",
		"H\x00\x09pzbudget\x09",
		demands.String(),
		"H\xff\xff", // a length and then nothing
		"",          // nothing at all
	}
	for _, garbage := range garbage {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.Write([]byte(garbage))
	}
	waitFor(t, 2*budgetLinkTimeout, "the coordinator drops the garbage", func() bool {
		return log.count("warn", "dropped a process") == len(garbage)
	})
	if coordinator.peers() != 1 || !coordinator.coordinates() || !peer.hasShare() {
		t.Fatal("the coordinator or the peer changed")
	}
	// Each has a half once the grace of the new coordinator is over.
	waitFor(t, budgetLinkGrace+5*budgetInterval, "a half for each process", func() bool {
		for _, socket := range []*budgetSocket{coordinator, peer} {
			if capacity := socket.link().budget.capacity(); capacity < 0.49*testSocketRate || capacity > 0.51*testSocketRate {
				return false
			}
		}
		return true
	})
}

// A socket file that a process left when it crashed is removed, and something
// that is not a socket is left alone.
func TestBudgetSocketStaleFile(t *testing.T) {
	t.Parallel()
	path := testSocketPath(t)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	listener.Close()
	if _, err = os.Lstat(path); err != nil {
		t.Fatal("no stale socket file:", err)
	}
	socket := openTestSocket(t, testBudgetName(t), path, testSocketRate, nil)
	if !socket.coordinates() {
		t.Fatal("the budget does not coordinate on a stale socket file")
	}
	socket.Close()
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		t.Error("the coordinator left its socket file:", err)
	}

	if err = os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := newRecordLogger()
	socket = openTestSocket(t, testBudgetName(t), path, testSocketRate, log)
	if socket.coordinates() || socket.link().limit.Load() != budgetUnlinked {
		t.Fatal("the budget uses a path that is not a socket")
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != "keep" {
		t.Error("the file at the path changed")
	}
	if !log.has("warn", "is not a socket") {
		t.Errorf("the log does not say why: %v", log.messages)
	}
}

// A process that names another rate takes the rate of the coordinator, with a
// warning.
func TestBudgetSocketRateOfTheCoordinator(t *testing.T) {
	t.Parallel()
	path := testSocketPath(t)
	first, second := testBudgetName(t), testBudgetName(t)
	openTestSocket(t, first, path, testSocketRate, nil)
	log := newRecordLogger()
	peer := openTestSocket(t, second, path, 2*testSocketRate, log)
	waitFor(t, time.Second, "the peer has a share", peer.hasShare)
	time.Sleep(3 * budgetInterval)
	if capacity := peer.link().budget.capacity(); capacity > testSocketRate/2+1 {
		t.Errorf("the peer has %.0f B/s, above the half of the rate of the coordinator", capacity)
	}
	if !log.has("warn", "the budget takes the rate of the coordinator") {
		t.Errorf("no warning: %v", log.messages)
	}
}

// Processes that start at once on a path with no socket: one of them
// coordinates and the others are its peers, whatever the order of their
// listens. A process that took the file of another one for its own would
// coordinate alone, and the processes would send up to twice the budget.
func TestBudgetSocketStartAtOnce(t *testing.T) {
	t.Parallel()
	const processes = 8
	for round := range 50 {
		path := testSocketPath(t)
		// Each link stands for a process: they connect at once, without the lock
		// of the budgets of one process.
		links := make([]*budgetLink, processes)
		var group sync.WaitGroup
		for i := range links {
			group.Go(func() {
				socket := &budgetSocket{path: path, rate: testSocketRate, logger: logger.NOP()}
				links[i] = newBudgetLink(&SharedBudget{name: testBudgetName(t)}, []*budgetSocket{socket})
			})
		}
		group.Wait()
		waitFor(t, 20*budgetInterval, fmt.Sprint("one coordinator with all the others as peers, round ", round), func() bool {
			var coordinators, peers int
			for _, link := range links {
				link.access.Lock()
				if link.listener != nil {
					coordinators++
					peers += len(link.peers)
				}
				link.access.Unlock()
			}
			return coordinators == 1 && peers == processes-1
		})
		for _, link := range links {
			link.close()
		}
	}
}

// A reload opens the socket with the new options before it closes the old
// ones: once the old ones are closed, the budget has the new rate, and the
// socket of the new path.
func TestBudgetSocketReload(t *testing.T) {
	t.Parallel()
	name := testBudgetName(t)
	path := testSocketPath(t)
	old := openTestSocket(t, name, path, testSocketRate, nil)
	member := joinSharedBudget(name, uint64(testSocketRate), 1, uint64(testSocketRate), nil)
	t.Cleanup(member.leave)
	lower := openTestSocket(t, name, path, testSocketRate/2, nil)
	old.Close()
	time.Sleep(3 * budgetInterval)
	if capacity := lower.link().budget.capacity(); capacity > testSocketRate/2+1 {
		t.Errorf("the capacity is %.0f B/s after a reload to %.0f", capacity, testSocketRate/2)
	}

	moved := filepath.Join(filepath.Dir(path), "moved.sock")
	log := newRecordLogger()
	elsewhere := openTestSocket(t, name, moved, testSocketRate/2, log)
	if !log.has("warn", "and then moves to "+moved) {
		t.Errorf("no warning: %v", log.messages)
	}
	lower.Close()
	if !elsewhere.coordinates() || elsewhere.link().path != moved {
		t.Fatal("the budget did not move to the new path")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Error("the budget left the old socket file:", err)
	}
}

// The coordinator drops a process that keeps its share and connects again: the
// shares stay within the budget meanwhile, and are halves again after the
// grace.
func TestBudgetSocketDropKeepsTheBudget(t *testing.T) {
	t.Parallel()
	path := testSocketPath(t)
	first, second := testBudgetName(t), testBudgetName(t)
	log := newRecordLogger()
	coordinator := openTestSocket(t, first, path, testSocketRate, log)
	peer := openTestSocket(t, second, path, testSocketRate, nil)
	startRealtimeLanes(t, first, second)
	waitFor(t, time.Second, "the peer has a share", peer.hasShare)
	time.Sleep(budgetLinkGrace + 3*budgetInterval)

	var highest uint64
	sample := func() {
		if sum := coordinator.link().limit.Load() + peer.link().limit.Load(); sum > highest {
			highest = sum
		}
	}
	coordinator.link().access.Lock()
	for dropped := range coordinator.link().peers {
		dropped.conn.Close()
	}
	coordinator.link().access.Unlock()
	for started := time.Now(); time.Since(started) < budgetLinkGrace+5*budgetInterval; {
		sample()
		time.Sleep(time.Millisecond)
	}
	if float64(highest) > testSocketRate+2 {
		t.Errorf("the shares were %d B/s together after the drop, above the budget of %.0f", highest, testSocketRate)
	}
	if !log.has("warn", "dropped a process") || coordinator.peers() != 1 {
		t.Fatal("the peer was not dropped, or is not back")
	}
	waitFor(t, budgetLinkGrace+5*budgetInterval, "a half for each process", func() bool {
		for _, socket := range []*budgetSocket{coordinator, peer} {
			if capacity := socket.link().budget.capacity(); capacity < 0.45*testSocketRate || capacity > 0.55*testSocketRate {
				return false
			}
		}
		return true
	})
}
