//go:build race

package policy

// timeScale widens the timing gates under the race detector, which slows
// this code several times over (review 6 L-3).
const timeScale = 10
