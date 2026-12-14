package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

// regionsEvery is how often the region database file is looked at
// (docs/design/traffic-stats.md, section 6).
const regionsEvery = 5 * time.Minute

// regionsSaveEvery is how often the store is asked again to record that
// regions are available, until it has.
const regionsSaveEvery = 15 * time.Second

// reloadRegions reads the region database if it changed.
func reloadRegions(m *traffic.MMDB, metrics *eventstore.Metrics, log *slog.Logger) {
	changed, err := m.Reload()
	switch {
	case err != nil:
		metrics.Traffic.MMDBFailures.Inc()
		if m.Available() {
			log.Warn("the region database was not read; the one before stays", "error", err)
		} else {
			log.Warn("the region database was not read; regions stay unknown", "error", err)
		}
	case changed:
		log.Info("region database read")
	}
}

// watchRegions reads the region database, at once and when it changes, and
// records in the store when regions become available, which the management
// API reports. The store may come up after the database is read, or before.
func watchRegions(ctx context.Context, m *traffic.MMDB, store func() *eventstore.Store, metrics *eventstore.Metrics, log *slog.Logger) {
	saved := false
	save := func() {
		st := store()
		if saved || st == nil || !m.Available() {
			return
		}
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := st.SaveRegionsAvailable(c); err != nil {
			log.Warn("recording that regions are available", "error", err)
			return
		}
		saved = true
	}
	reloadRegions(m, metrics, log)
	read := time.NewTicker(regionsEvery)
	defer read.Stop()
	again := time.NewTicker(regionsSaveEvery)
	defer again.Stop()
	for {
		save()
		select {
		case <-ctx.Done():
			return
		case <-read.C:
			reloadRegions(m, metrics, log)
		case <-again.C:
		}
	}
}
