package congestion

import (
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// The line of the house: 200 Mbit/s and 100 ms RTT, 3 to 6 % random loss,
// and a policer that was seen to pass 115 Mbit/s.
var simLine = simLink{bytesPerSecond: 25e6, delay: 50 * time.Millisecond, queue: 1 << 20}

const (
	simLimit = 115e6 / 8
	simBurst = 50 * time.Millisecond
)

// The bounds of the tests are the claims of the design, not what one run
// gave. Each case runs once per seed. The median seed must meet the claim,
// and the worst seed a wider bound.
const (
	// At a policer the sender loses the random loss and at most this much
	// more.
	simExtraLoss      = 0.02
	simWorstExtraLoss = 0.04
	// The delivery rate is at least this share of the one of plain BBR on
	// the same path with the same seed.
	simDelivery      = 0.97
	simWorstDelivery = 0.90
)

// simSeeds are the seeds of the runs: 20, or 3 with -short and under the
// race detector. POLICER_SIM_SEEDS sets another number.
func simSeeds() []int64 {
	count := 20
	if testing.Short() || simRace {
		count = 3
	}
	if n, err := strconv.Atoi(os.Getenv("POLICER_SIM_SEEDS")); err == nil && n > 0 {
		count = n
	}
	seeds := make([]int64, count)
	for i := range seeds {
		seeds[i] = int64(i + 1)
	}
	return seeds
}

// simRun is one part of the runs of one seed: plain BBR and BBR with the
// detection on the same path.
type simRun struct {
	seed            int64
	plain, detected pathRates
	// The verdicts of a policer in the whole run, and the candidate rates
	// of its trials.
	verdicts int
	trials   []Bandwidth
}

// simCase is one part of a case, with a run per seed.
type simCase []simRun

func median(values []float64) float64 {
	slices.Sort(values)
	return values[len(values)/2]
}

func (c simCase) values(f func(simRun) float64) []float64 {
	values := make([]float64, len(c))
	for i, run := range c {
		values[i] = f(run)
	}
	return values
}

// loss is the loss with the detection: of the median seed and of the worst.
func (c simCase) loss() (float64, float64) {
	values := c.values(func(r simRun) float64 { return r.detected.loss })
	return median(values), slices.Max(values)
}

// plainLoss is the loss of plain BBR: of the median seed and the least.
func (c simCase) plainLoss() (float64, float64) {
	values := c.values(func(r simRun) float64 { return r.plain.loss })
	return median(values), slices.Min(values)
}

// delivery is the delivery rate with the detection as a share of the one of
// plain BBR with the same seed: of the median seed and of the worst.
func (c simCase) delivery() (float64, float64) {
	values := c.values(func(r simRun) float64 { return r.detected.delivered / r.plain.delivered })
	return median(values), slices.Min(values)
}

// verdicts are the least and the most verdicts of a policer in a run.
func (c simCase) verdicts() (int, int) {
	values := c.values(func(r simRun) float64 { return float64(r.verdicts) })
	return int(slices.Min(values)), int(slices.Max(values))
}

// capped are the least and the most seconds with a cap.
func (c simCase) capped() (int, int) {
	values := c.values(func(r simRun) float64 { return float64(r.detected.capped) })
	return int(slices.Min(values)), int(slices.Max(values))
}

// trials is the most trials in a run, and the least candidate rate of all of
// them in Mbit/s.
func (c simCase) trials() (int, float64) {
	var most int
	least := -1.0
	for _, run := range c {
		most = max(most, len(run.trials))
		for _, rate := range run.trials {
			if mbps := float64(rate) / 1e6; least < 0 || mbps < least {
				least = mbps
			}
		}
	}
	return most, least
}

// medianRun is the run with the median of f.
func (c simCase) medianRun(f func(simRun) float64) simRun {
	sorted := slices.Clone(c)
	slices.SortFunc(sorted, func(a, b simRun) int {
		switch {
		case f(a) < f(b):
			return -1
		case f(a) > f(b):
			return 1
		default:
			return 0
		}
	})
	return sorted[len(sorted)/2]
}

func (r pathRates) String() string {
	return fmt.Sprintf("%.1f / %.1f / %.2f %%", r.sent, r.delivered, 100*r.loss)
}

// requirePoliced checks the claim for a sender at a policer, with random as
// the random loss of the path.
func (c simCase) requirePoliced(t *testing.T, random float64) {
	t.Helper()
	loss, worstLoss := c.loss()
	if loss > random+simExtraLoss {
		t.Errorf("the median seed lost %.2f%%, more than %.1f%%", 100*loss, 100*(random+simExtraLoss))
	}
	if worstLoss > random+simWorstExtraLoss {
		t.Errorf("the worst seed lost %.2f%%, more than %.1f%%", 100*worstLoss, 100*(random+simWorstExtraLoss))
	}
	c.requireDelivery(t)
}

// requireDelivery checks that the detection costs little of the delivery
// rate.
func (c simCase) requireDelivery(t *testing.T) {
	t.Helper()
	delivery, worst := c.delivery()
	if delivery < simDelivery {
		t.Errorf("the median seed delivered %.3f of plain BBR, under %.2f", delivery, simDelivery)
	}
	if worst < simWorstDelivery {
		t.Errorf("the worst seed delivered %.3f of plain BBR, under %.2f", worst, simWorstDelivery)
	}
}

// requireNoCap checks that no run had a verdict or a cap.
func (c simCase) requireNoCap(t *testing.T) {
	t.Helper()
	_, verdicts := c.verdicts()
	_, capped := c.capped()
	if verdicts != 0 || capped != 0 {
		t.Errorf("up to %d verdicts, capped for up to %d s", verdicts, capped)
	}
}

// simWindow is a part of a run, from one second to another.
type simWindow struct{ from, to int }

// comparePath runs plain BBR and BBR with the detection over path, once per
// seed, and returns the runs in each window.
func comparePath(t *testing.T, path simPath, windows ...simWindow) []simCase {
	t.Helper()
	var end int
	for _, window := range windows {
		end = max(end, window.to)
	}
	seeds := simSeeds()
	cases := make([]simCase, len(windows))
	for i := range cases {
		cases[i] = make(simCase, len(seeds))
	}
	var group sync.WaitGroup
	for n, seed := range seeds {
		group.Add(1)
		go func() {
			defer group.Done()
			var log func(format string, a ...any)
			if testing.Verbose() && n == 0 {
				log = t.Logf
			}
			d := time.Duration(end) * time.Second
			plain := runPath(path, false, d, seed, nil)
			detected := runPath(path, true, d, seed, log)
			for i, window := range windows {
				cases[i][n] = simRun{
					seed:     seed,
					plain:    plain.rates(window.from, window.to),
					detected: detected.rates(window.from, window.to),
					verdicts: detected.verdicts,
					trials:   detected.trials,
				}
			}
		}()
	}
	group.Wait()
	for i, window := range windows {
		c := cases[i]
		loss, worstLoss := c.loss()
		plainLoss, leastPlainLoss := c.plainLoss()
		delivery, worstDelivery := c.delivery()
		leastVerdicts, mostVerdicts := c.verdicts()
		leastCapped, mostCapped := c.capped()
		trials, leastTrial := c.trials()
		t.Logf("%s, %d s to %d s, %d seeds: sent / delivered / lost of the seed with the median loss", t.Name(), window.from, window.to, len(seeds))
		t.Logf("  plain BBR:      %s (loss: median %.2f%%, least %.2f%%)",
			c.medianRun(func(r simRun) float64 { return r.plain.loss }).plain, 100*plainLoss, 100*leastPlainLoss)
		t.Logf("  with detection: %s (loss: median %.2f%%, worst %.2f%%)",
			c.medianRun(func(r simRun) float64 { return r.detected.loss }).detected, 100*loss, 100*worstLoss)
		t.Logf("  delivery against plain BBR: median %.3f, worst %.3f; verdicts %d to %d, capped %d to %d s, up to %d trials, least under %.1f Mbit/s",
			delivery, worstDelivery, leastVerdicts, mostVerdicts, leastCapped, mostCapped, trials, leastTrial)
	}
	return cases
}

// comparePathIn is comparePath with one window.
func comparePathIn(t *testing.T, path simPath, from, to int) simCase {
	t.Helper()
	return comparePath(t, path, simWindow{from, to})[0]
}

func policedPath(loss float64) simPath {
	return simPath{link: simLine, burst: simBurst, steps: []pathStep{{limit: simLimit, loss: loss}}}
}

// With the detection off the sender has no detector, and PacingRate takes
// the path it took before. With it on and no loss to look at, the sender
// sends the same packets at the same times.
func TestPolicerDetectionOffByDefault(t *testing.T) {
	t.Parallel()
	requireTrue(t, NewBbrSenderWithProfile(simPacketSize, ProfileStandard).policer == nil)
	requireTrue(t, NewBbrSenderWithCarefulResume(simPacketSize, ProfileStandard, nil, simPeer, nil).policer == nil)
	requireTrue(t, NewBbrSenderWithOptions(simPacketSize, SenderOptions{}).policer == nil)
	requireTrue(t, NewBbrSenderWithOptions(simPacketSize, SenderOptions{PolicerDetection: true}).policer != nil)

	for name, path := range map[string]simPath{
		"clean line":     {link: simLine, steps: []pathStep{{}}},
		"5% random loss": {link: simLine, steps: []pathStep{{loss: 0.05}}},
		"shaper":         {link: simLine, shaper: true, burst: simBurst, steps: []pathStep{{limit: simLimit}}},
	} {
		plain := runPath(path, false, 30*time.Second, 1, nil)
		detected := runPath(path, true, 30*time.Second, 1, nil)
		requireTrue(t, reflect.DeepEqual(plain, detected), name)
	}
}

// The simulation has the problem that the detection is for: plain BBR loses
// more than the random loss at a policer.
func TestPlainBBROverdrivesPolicer(t *testing.T) {
	t.Parallel()
	for _, loss := range []float64{0, 0.05} {
		t.Run(fmt.Sprintf("%.0f%% random loss", 100*loss), func(t *testing.T) {
			t.Parallel()
			plain, least := comparePathIn(t, policedPath(loss), 10, 60).plainLoss()
			if plain < loss+2*simExtraLoss {
				t.Errorf("the median seed lost %.2f%%", 100*plain)
			}
			if least < loss+simExtraLoss {
				t.Errorf("a seed lost %.2f%%", 100*least)
			}
		})
	}
}

// At a policer the detection gives a verdict and holds the pacing rate at the
// rate of the policer: the loss falls to the random loss and a little more,
// and the delivery rate stays.
func TestPolicerDetectionHoldsTheRate(t *testing.T) {
	t.Parallel()
	deep := func(loss float64) simPath {
		path := policedPath(loss)
		path.burst = 500 * time.Millisecond
		return path
	}
	behind := policedPath(0.05)
	behind.lossAfterLimit = true
	for _, c := range []struct {
		name string
		path simPath
		loss float64
	}{
		{"no random loss", policedPath(0), 0},
		{"5% random loss before the policer", policedPath(0.05), 0.05},
		{"5% random loss behind the policer", behind, 0.05},
		{"bucket of 500 ms", deep(0), 0},
		{"bucket of 500 ms, 5% random loss", deep(0.05), 0.05},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			result := comparePathIn(t, c.path, 10, 60)
			result.requirePoliced(t, c.loss)
			// A second verdict is the answer to a probe that took a deep
			// bucket for a policer that is gone. There must be no third.
			if least, most := result.verdicts(); least == 0 || most > 2 {
				t.Errorf("%d to %d verdicts", least, most)
			}
		})
	}
}

// Steady random loss gives no cap, whether it changes or is far above what
// the line has. Bursts of loss can come in step with the trial, the proof
// and the second trial, and then they look like a policer: that must be
// rare, and the cap must go soon. The trials cost little, and none of them
// is under a rate that the sender had only for a moment, as after
// PROBE_RTT.
func TestPolicerDetectionIgnoresRandomLoss(t *testing.T) {
	t.Parallel()
	var changing []pathStep
	for i := range 9 {
		changing = append(changing, pathStep{from: time.Duration(i) * 7 * time.Second, loss: 0.03 + 0.03*float64(i%2)})
	}
	// Bursts of 12 to 25 % loss, 0.3 to 1.2 s long, some seconds apart.
	bursts := []pathStep{{loss: 0.05}}
	random := rand.New(rand.NewSource(7))
	for at := 3 * time.Second; at < time.Minute; at += time.Duration(2+random.Intn(4)) * time.Second {
		length := time.Duration(300+random.Intn(900)) * time.Millisecond
		bursts = append(bursts, pathStep{from: at, loss: 0.12 + 0.13*random.Float64()}, pathStep{from: at + length, loss: 0.05})
	}
	for _, c := range []struct {
		name  string
		steps []pathStep
	}{
		{"5%", []pathStep{{loss: 0.05}}},
		{"3% and 6% in turns", changing},
		{"5% with bursts", bursts},
		{"12%", []pathStep{{loss: 0.12}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			result := comparePathIn(t, simPath{link: simLine, steps: c.steps}, 10, 60)
			if c.name == "5% with bursts" {
				var wrong int
				for _, run := range result {
					wrong += min(run.verdicts, 1)
				}
				if _, capped := result.capped(); 20*wrong > len(result) || capped > 10 {
					t.Errorf("%d of %d seeds with a verdict, capped for up to %d s", wrong, len(result), capped)
				}
			} else {
				result.requireNoCap(t)
			}
			result.requireDelivery(t)
			plain := result.medianRun(func(r simRun) float64 { return r.plain.delivered }).plain.delivered
			if _, least := result.trials(); least >= 0 && least < plain/2 {
				t.Errorf("a trial under %.1f Mbit/s on a line that delivers %.1f Mbit/s", least, plain)
			}
		})
	}
}

// The random loss changes under a standing policer. The cap follows.
func TestPolicerDetectionWithChangingLoss(t *testing.T) {
	t.Parallel()
	var steps []pathStep
	for i := range 9 {
		steps = append(steps, pathStep{from: time.Duration(i) * 7 * time.Second, limit: simLimit, loss: 0.03 + 0.03*float64(i%2)})
	}
	// The mean random loss of the part that is measured.
	comparePathIn(t, simPath{link: simLine, burst: simBurst, steps: steps}, 10, 60).requirePoliced(t, 0.045)
}

// A burst of random loss under a standing policer does not move the cap for
// good: some seconds after the burst the sender loses what it lost before.
func TestPolicerDetectionWithLossBurstUnderTheCap(t *testing.T) {
	t.Parallel()
	for _, burst := range []float64{0.15, 0.25, 0.40, 0.60} {
		t.Run(fmt.Sprintf("%.0f%%", 100*burst), func(t *testing.T) {
			t.Parallel()
			path := policedPath(0.05)
			path.steps = append(path.steps,
				pathStep{from: 30 * time.Second, limit: simLimit, loss: burst},
				pathStep{from: 32 * time.Second, limit: simLimit, loss: 0.05})
			results := comparePath(t, path, simWindow{10, 30}, simWindow{42, 80})
			before, _ := results[0].loss()
			after, worst := results[1].loss()
			if after > before+simExtraLoss {
				t.Errorf("the median seed lost %.2f%% after the burst, %.2f%% before", 100*after, 100*before)
			}
			if worst > before+simWorstExtraLoss {
				t.Errorf("the worst seed lost %.2f%% after the burst, the median %.2f%% before", 100*worst, 100*before)
			}
			results[1].requireDelivery(t)
		})
	}
}

// A policer appears in the middle of a transfer, under 5 % random loss.
func TestPolicerDetectionWhenPolicerAppears(t *testing.T) {
	t.Parallel()
	path := simPath{link: simLine, burst: simBurst, steps: []pathStep{{loss: 0.05}, {from: 30 * time.Second, limit: simLimit, loss: 0.05}}}
	// The ten seconds in which it is found, then the rest.
	results := comparePath(t, path, simWindow{30, 40}, simWindow{40, 70})
	if capped := results[0].medianRun(func(r simRun) float64 { return float64(r.detected.capped) }).detected.capped; capped < 5 {
		t.Errorf("the median seed was capped for %d s of the first 10 s", capped)
	}
	results[1].requirePoliced(t, 0.05)
}

// A policer lifts in the middle of a transfer. The cap goes with the next
// probe, which is at most policerMaxProbeInterval rounds away.
func TestPolicerDetectionWhenPolicerLifts(t *testing.T) {
	t.Parallel()
	for _, loss := range []float64{0, 0.05} {
		t.Run(fmt.Sprintf("%.0f%% random loss", 100*loss), func(t *testing.T) {
			t.Parallel()
			path := simPath{link: simLine, burst: simBurst, steps: []pathStep{{limit: simLimit, loss: loss}, {from: 40 * time.Second, loss: loss}}}
			// Under the policer, the time in which the cap goes, and after.
			results := comparePath(t, path, simWindow{10, 40}, simWindow{40, 65}, simWindow{65, 90})
			results[0].requirePoliced(t, loss)
			if _, capped := results[2].capped(); capped != 0 {
				t.Errorf("capped for %d s, 25 s after the policer went", capped)
			}
			results[2].requireDelivery(t)
		})
	}
}

// The rate of a policer changes. A lower rate is found by the trigger, a
// higher one by the probe.
func TestPolicerDetectionWhenPolicerChanges(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		limit float64
	}{
		{"falls to 80 Mbit/s", 80e6 / 8},
		{"rises to 125 Mbit/s", 125e6 / 8},
		{"rises to 150 Mbit/s", 150e6 / 8},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			path := simPath{link: simLine, burst: simBurst, steps: []pathStep{{limit: simLimit, loss: 0.05}, {from: 30 * time.Second, limit: c.limit, loss: 0.05}}}
			comparePathIn(t, path, 55, 90).requirePoliced(t, 0.05)
		})
	}
}

// An application that sends less than the policer passes never meets it.
func TestPolicerDetectionWithAppLimitedFlow(t *testing.T) {
	t.Parallel()
	path := policedPath(0.05)
	path.appRate = 12e6 / 8
	result := comparePathIn(t, path, 10, 60)
	result.requireNoCap(t)
	if _, worst := result.delivery(); worst < 0.99 {
		t.Errorf("the worst seed delivered %.3f of plain BBR", worst)
	}
}

// An application that sends more than the policer passes, and less than BBR
// would, keeps BBR in STARTUP. The detection works there too.
func TestPolicerDetectionWithAppAboveThePolicer(t *testing.T) {
	t.Parallel()
	path := policedPath(0.05)
	path.appRate = 150e6 / 8
	result := comparePathIn(t, path, 10, 60)
	result.requirePoliced(t, 0.05)
	if least, _ := result.verdicts(); least == 0 {
		t.Error("a seed without a verdict")
	}
}

// An application that sends and stops. A round with a stop in it has a low
// delivery rate and the loss of the policer, and is no base for a limit: the
// detection must not cost such a flow its rate. A cap does cost it the
// tokens that the bucket gains in each stop, which plain BBR spends: one
// bucket of 50 ms in 2.3 s is 2 % of the rate. So the bound is 95 % here.
func TestPolicerDetectionWithOnOffFlow(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		on, off time.Duration
		loss    float64
	}{
		{2 * time.Second, 300 * time.Millisecond, 0.05},
		{150 * time.Millisecond, 100 * time.Millisecond, 0},
		{150 * time.Millisecond, 100 * time.Millisecond, 0.05},
	} {
		t.Run(fmt.Sprintf("%s on, %s off, %.0f%% random loss", c.on, c.off, 100*c.loss), func(t *testing.T) {
			t.Parallel()
			path := policedPath(c.loss)
			path.appOn, path.appOff = c.on, c.off
			result := comparePathIn(t, path, 10, 60)
			if delivery, worst := result.delivery(); delivery < 0.95 || worst < simWorstDelivery {
				t.Errorf("delivered %.3f of plain BBR, the worst seed %.3f", delivery, worst)
			}
			plain, _ := result.plainLoss()
			if loss, _ := result.loss(); loss > plain {
				t.Errorf("the median seed lost %.2f%%, plain BBR %.2f%%", 100*loss, 100*plain)
			}
		})
	}
}

// The bottleneck behind a policer that was found falls a little under the
// rate of the policer, and it has a deep queue. The cap must not keep a
// queue standing there.
func TestPolicerDetectionWithBottleneckUnderTheCap(t *testing.T) {
	t.Parallel()
	for _, share := range []float64{0.87, 0.90, 0.97} {
		for _, loss := range []float64{0, 0.05} {
			t.Run(fmt.Sprintf("%.2f of the policer, %.0f%% random loss", share, 100*loss), func(t *testing.T) {
				t.Parallel()
				link := simLine
				link.queue = 4 << 20
				path := simPath{link: link, burst: simBurst, steps: []pathStep{
					{limit: simLimit, loss: loss},
					{from: 30 * time.Second, limit: simLimit, loss: loss, link: share * simLimit},
				}}
				result := comparePathIn(t, path, 40, 90)
				result.requireDelivery(t)
				plain := result.medianRun(func(r simRun) float64 { return float64(r.plain.queue) }).plain.queue
				detected := result.medianRun(func(r simRun) float64 { return float64(r.detected.queue) }).detected.queue
				worst := time.Duration(slices.Max(result.values(func(r simRun) float64 { return float64(r.detected.queue) })))
				t.Logf("  mean time in the queue: plain BBR %s, with detection %s, worst seed %s", plain, detected, worst)
				if detected > plain+10*time.Millisecond {
					t.Errorf("the median seed held a queue of %s, plain BBR %s", detected, plain)
				}
				if worst > plain+25*time.Millisecond {
					t.Errorf("the worst seed held a queue of %s, plain BBR %s", worst, plain)
				}
			})
		}
	}
}

// A shaper queues before it drops. BBR handles that alone, and the detection
// stays out of it. A shaper with a queue of a few milliseconds acts as a
// policer, and a cap at its rate does no harm.
func TestPolicerDetectionWithShaper(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		queue time.Duration
		loss  float64
	}{
		{"queue of 50 ms", simBurst, 0},
		{"queue of 50 ms, 5% random loss", simBurst, 0.05},
		{"queue of 10 ms", 10 * time.Millisecond, 0},
		{"queue of 10 ms, 5% random loss", 10 * time.Millisecond, 0.05},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			path := simPath{link: simLine, shaper: true, burst: c.queue, steps: []pathStep{{limit: simLimit, loss: c.loss}}}
			result := comparePathIn(t, path, 10, 60)
			if c.queue == simBurst {
				result.requireNoCap(t)
			}
			plain, _ := result.plainLoss()
			if loss, worst := result.loss(); loss > plain+simExtraLoss || worst > plain+simWorstExtraLoss {
				t.Errorf("lost %.2f%% (worst seed %.2f%%), plain BBR %.2f%%", 100*loss, 100*worst, 100*plain)
			}
			result.requireDelivery(t)
		})
	}
}

// A bottleneck with a short queue and no policer drops as a policer does. A
// cap at its rate is the right answer there too.
func TestPolicerDetectionAtShallowBottleneck(t *testing.T) {
	t.Parallel()
	link := simLine
	link.queue = 64 << 10
	result := comparePathIn(t, simPath{link: link, steps: []pathStep{{loss: 0.05}}}, 10, 60)
	plain, _ := result.plainLoss()
	if loss, _ := result.loss(); loss > plain {
		t.Errorf("the median seed lost %.2f%%, plain BBR %.2f%%", 100*loss, 100*plain)
	}
	result.requireDelivery(t)
}

// Other lines: a short and a long RTT, and a low and a high policer. The
// claim is the same.
func TestPolicerDetectionOnOtherLines(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name         string
		link, limit  float64
		delay, burst time.Duration
	}{
		{"20 ms RTT", 200e6 / 8, 115e6 / 8, 10 * time.Millisecond, 20 * time.Millisecond},
		{"200 ms RTT, 40 Mbit/s", 100e6 / 8, 40e6 / 8, 100 * time.Millisecond, simBurst},
		{"policer at 20 Mbit/s", 200e6 / 8, 20e6 / 8, 50 * time.Millisecond, simBurst},
		{"policer at 180 Mbit/s", 200e6 / 8, 180e6 / 8, 50 * time.Millisecond, simBurst},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			link := simLink{bytesPerSecond: c.link, delay: c.delay, queue: 1 << 20}
			path := simPath{link: link, burst: c.burst, steps: []pathStep{{limit: c.limit, loss: 0.05}}}
			comparePathIn(t, path, 10, 60).requirePoliced(t, 0.05)
		})
	}
}
