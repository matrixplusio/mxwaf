//go:build race

package snapshot

// raceOn: the memory gates do not run under the race detector, which
// changes what the heap holds.
const raceOn = true
