//go:build race

package fileconfig

// The race detector slows the cost tests about tenfold.
const timeScale = 10
