//go:build !linux

package preflight

func containerToolMemory(uint64) (uint64, error) { return 0, nil }

func limitResources(int, uint64) error { return nil }
