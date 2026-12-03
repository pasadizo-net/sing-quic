package congestion

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// Busy members have parts of the budget in proportion to their weights.
func TestBudgetWeightsBusyMembers(t *testing.T) {
	t.Parallel()
	for _, weights := range [][]uint32{{4, 1, 1, 1}, {2, 1}, {3, 3, 2}, {100, 1}} {
		t.Run(fmt.Sprint(weights), func(t *testing.T) {
			t.Parallel()
			budget := newTestBudget(t)
			load := make([]float64, len(weights))
			var sum float64
			for i, weight := range weights {
				budget.addWeighted(testBudgetRate, weight)
				load[i] = all
				sum += float64(weight)
			}
			budget.run(10, load...)
			for i, weight := range weights {
				requireShare(t, fmt.Sprint("member ", i), budget.share(i), testBudgetRate*float64(weight)/sum, 0.001)
			}
		})
	}
}

// A weight of zero is one.
func TestBudgetWeightZeroIsOne(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	budget.addWeighted(testBudgetRate, 0)
	budget.addWeighted(testBudgetRate, 1)
	budget.run(10, all, all)
	requireShare(t, "weight 0", budget.share(0), testBudgetRate/2, 0.001)
	requireShare(t, "weight 1", budget.share(1), testBudgetRate/2, 0.001)
}

// A member with a high weight that uses less than its part keeps what it uses
// with the headroom, and the others share the rest by their own weights.
func TestBudgetWeightsPartLoad(t *testing.T) {
	t.Parallel()
	floor := testBudgetRate * budgetFloorShare
	t.Run("4,1,1,1", func(t *testing.T) {
		t.Parallel()
		budget := newTestBudget(t)
		budget.addWeighted(testBudgetRate, 4)
		for range 3 {
			budget.addWeighted(testBudgetRate, 1)
		}
		const part = 0.1 * testBudgetRate
		budget.run(10, part, all, all, all)
		kept := budgetHeadroom*part + floor
		requireShare(t, "part load", budget.share(0), kept, 0.001)
		for i := 1; i < 4; i++ {
			requireShare(t, fmt.Sprint("busy ", i), budget.share(i), (testBudgetRate-kept)/3, 0.001)
		}
		// It uses its part now: 4/7 of the budget within a few intervals.
		budget.run(3, all, all, all, all)
		requireShare(t, "busy again", budget.share(0), testBudgetRate*4/7, 0.001)
	})
	t.Run("1,2,1", func(t *testing.T) {
		t.Parallel()
		budget := newTestBudget(t)
		budget.addWeighted(testBudgetRate, 1)
		budget.addWeighted(testBudgetRate, 2)
		budget.addWeighted(testBudgetRate, 1)
		const part = 0.1 * testBudgetRate
		budget.run(10, part, all, all)
		kept := budgetHeadroom*part + floor
		requireShare(t, "part load", budget.share(0), kept, 0.001)
		requireShare(t, "weight 2", budget.share(1), (testBudgetRate-kept)*2/3, 0.001)
		requireShare(t, "weight 1", budget.share(2), (testBudgetRate-kept)/3, 0.001)
	})
}

// A member with a high weight that asks for less than its part has what it asks
// for, and the others share the rest.
func TestBudgetWeightsOwnRates(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	budget.addWeighted(20*simMbit, 4)
	budget.addWeighted(testBudgetRate, 1)
	budget.addWeighted(testBudgetRate, 2)
	budget.run(10, all, all, all)
	requireShare(t, "own rate", budget.share(0), 20*simMbit, 0.001)
	requireShare(t, "weight 1", budget.share(1), (testBudgetRate-20*simMbit)/3, 0.001)
	requireShare(t, "weight 2", budget.share(2), (testBudgetRate-20*simMbit)*2/3, 0.001)
}

// What is left when every demand is met goes to the members by their weights.
func TestBudgetWeightsLeftOver(t *testing.T) {
	t.Parallel()
	budget := newTestBudget(t)
	budget.addWeighted(testBudgetRate, 3)
	budget.addWeighted(testBudgetRate, 1)
	budget.run(10, 0, 0)
	floor := testBudgetRate * budgetFloorShare
	requireShare(t, "weight 3", budget.share(0), floor+(testBudgetRate-2*floor)*3/4, 0.001)
	requireShare(t, "weight 1", budget.share(1), floor+(testBudgetRate-2*floor)/4, 0.001)
}

// Random loads and weights, members that come and go: the shares are never above
// the budget.
func TestBudgetWeightsSumNeverAboveTheBudget(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewSource(1))
	budget := newTestBudget(t)
	var load []float64
	for range 2000 {
		switch {
		case len(budget.members) < 2 || random.Intn(10) == 0 && len(budget.members) < 24:
			budget.addWeighted(testBudgetRate*(0.05+random.Float64()), uint32(random.Intn(10)))
			load = append(load, 0)
			budget.requireSum()
		case random.Intn(20) == 0:
			budget.members[random.Intn(len(budget.members))].leave()
			budget.requireSum()
		}
		for i := range load {
			switch random.Intn(6) {
			case 0:
				load[i] = all
			case 1:
				load[i] = 0
			case 2:
				load[i] = random.Float64() * testBudgetRate
			}
		}
		budget.run(1, load...)
	}
}

// One lane of weight 4 and three of weight 1. When all are busy they send 4/7 and
// 1/7 of the budget. When the lane of weight 4 has data for 10 % of the budget,
// it sends that, and the others share the rest of the budget in equal parts.
func TestBudgetSimWeights(t *testing.T) {
	t.Parallel()
	const (
		duration = 20 * time.Second
		rest     = budgetSimRate * (1 - budgetHeadroom*0.1 - budgetFloorShare)
	)
	for _, test := range []struct {
		name string
		load float64 // of the lane of weight 4, all it may send if zero
		want []float64
	}{
		{"busy", 0, []float64{budgetSimRate * 4 / 7, budgetSimRate / 7, budgetSimRate / 7, budgetSimRate / 7}},
		// The light lane keeps a quarter on top of its rate and the floor.
		{"light", 0.1 * budgetSimRate, []float64{0.1 * budgetSimRate, rest / 3, rest / 3, rest / 3}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			lanes := busyLanes(4, budgetSimRate)
			for i := range lanes {
				lanes[i].weight = 1
			}
			lanes[0].weight, lanes[0].load = 4, test.load
			result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetSimRate, lanes: lanes, rtt: simRTT, duration: duration})
			for lane := range lanes {
				rate := result.rate(lane, time.Second, duration)
				t.Logf("lane of weight %d sent %.2f Mbit/s (%.2f%% of the budget), expected %.2f", lanes[lane].weight, simMbits(rate), percent(rate, budgetSimRate), simMbits(test.want[lane]))
				if rate < 0.95*test.want[lane] || rate > 1.05*test.want[lane] {
					t.Errorf("lane %d sent %.2f Mbit/s, more than 5%% from %.2f", lane, simMbits(rate), simMbits(test.want[lane]))
				}
			}
			if total := result.total(time.Second, duration); total < 0.95*budgetSimRate {
				t.Errorf("the lanes sent %.2f%% of the budget, under 95%%", percent(total, budgetSimRate))
			}
			requireUnderBudget(t, result, budgetSimRate, duration)
		})
	}
}

// Interactive traffic on a lane of weight 4: it is light and starts while three
// lanes of weight 1 are busy. It has the rate of its data within a few intervals,
// and gives the rest back when it stops.
func TestBudgetSimWeightedLaneStarts(t *testing.T) {
	t.Parallel()
	const (
		duration = 10 * time.Second
		startAt  = 4 * time.Second
		stopAt   = 7 * time.Second
		load     = 0.3 * budgetSimRate
	)
	lanes := busyLanes(4, budgetSimRate)
	lanes[0].weight, lanes[0].load, lanes[0].from, lanes[0].to, lanes[0].keepAlive = 4, load, startAt, stopAt, time.Second
	result := runBudgetSim(budgetSim{name: testBudgetName(t), budget: budgetSimRate, lanes: lanes, rtt: simRTT, duration: duration})
	reached := result.reached(0, startAt, 0.9*load)
	during := result.rate(0, startAt+time.Second, stopAt)
	after := result.rate(1, stopAt+time.Second, duration)
	t.Logf("a lane of weight 4 with %.2f Mbit/s of data starts beside 3 busy lanes: 90%% of its rate after %v, %.2f Mbit/s later; a busy lane sends %.2f Mbit/s after it stopped",
		simMbits(load), reached, simMbits(during), simMbits(after))
	if reached < 0 || reached > 500*time.Millisecond {
		t.Errorf("the lane had 90%% of its rate after %v, not within 500 ms", reached)
	}
	if during < 0.97*load {
		t.Errorf("the lane sent %.2f Mbit/s of its %.2f", simMbits(during), simMbits(load))
	}
	if after < 0.9*budgetSimRate/3 {
		t.Errorf("a busy lane sent %.2f Mbit/s after the weighted lane stopped, under 90%% of a third of the budget", simMbits(after))
	}
	requireUnderBudget(t, result, budgetSimRate, duration)
}
