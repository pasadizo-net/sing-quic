//go:build race

package congestion

// The race detector makes the simulation some six times slower, and the
// simulation has one goroutine per run.
const simRace = true
