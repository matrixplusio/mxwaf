package eventstore

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

// TrafficState is what the store writes down for the query side: its
// retentions, and how far summaries were deleted early when full.
type TrafficState struct {
	// Known says a store with statistics has run against the database.
	Known                                          bool
	MinuteRetention, HourRetention, EventRetention time.Duration
	EvictedBefore                                  time.Time
	// Regions says the store has a region database loaded.
	Regions bool
}

// TimedCounters are the counters of every row at one time, summed.
type TimedCounters struct {
	Time time.Time
	C    traffic.Counters
}

// TrafficRow is one minute or hour row, with what was asked of it.
type TrafficRow struct {
	Time                      time.Time
	Gateway, Namespace, Route string
	C                         traffic.Counters
	Hour                      traffic.Hour
}

// Want says what of a row to read beyond its counters: the tables are
// large, and most answers need one of them.
type Want struct {
	Extras, Tops, Regions, Sketches bool
}

// Attacker is a client address of blocked-kind events.
type Attacker struct {
	Address  string
	Events   int64
	LastSeen time.Time
	Region   map[string]string
}

// scopeFilter writes the scope as SQL over columns gateway, namespace,
// route and timeCol, every value a parameter. An empty scope matches
// nothing: no gateway must never read as every one.
func scopeFilter(sc traffic.Scope, timeCol string, args *[]any) string {
	add := func(v any) string {
		*args = append(*args, v)
		return "$" + strconv.Itoa(len(*args))
	}
	var parts []string
	switch {
	case sc.All:
	case len(sc.Gateways) > 0:
		parts = append(parts, "gateway = ANY("+add(sc.Gateways)+"::text[]) AND "+timeCol+" >= "+add(sc.GatewaySince)+"::timestamptz")
	case len(sc.Pairs) > 0:
		gws, nss, since := make([]string, len(sc.Pairs)), make([]string, len(sc.Pairs)), make([]time.Time, len(sc.Pairs))
		for i, p := range sc.Pairs {
			gws[i], nss[i], since[i] = p.Gateway, p.Namespace, p.Since
		}
		parts = append(parts, "EXISTS (SELECT 1 FROM unnest("+add(gws)+"::text[], "+add(nss)+"::text[], "+add(since)+
			"::timestamptz[]) AS p(g, n, s) WHERE p.g = gateway AND p.n = namespace AND "+timeCol+" >= p.s)")
	default:
		return "false"
	}
	if len(sc.Routes) > 0 {
		nss, rts := make([]string, len(sc.Routes)), make([]string, len(sc.Routes))
		for i, r := range sc.Routes {
			nss[i], rts[i] = r[0], r[1]
		}
		parts = append(parts, "(namespace, route) IN (SELECT * FROM unnest("+add(nss)+"::text[], "+add(rts)+"::text[]))")
	}
	if len(parts) == 0 {
		return "true"
	}
	return strings.Join(parts, " AND ")
}

func trafficTable(hourly bool) (table, col string) {
	if hourly {
		return "traffic_hour", "hour"
	}
	return "traffic_minute", "minute"
}

// TrafficState reads what the store wrote down.
func (rd *Reader) TrafficState(ctx context.Context) (TrafficState, error) {
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	rows, err := rd.pool.Query(ctx, `SELECT key, value FROM traffic_state`)
	if err != nil {
		return TrafficState{}, SafeError(err)
	}
	defer rows.Close()
	var st TrafficState
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return TrafficState{}, SafeError(err)
		}
		secs := func() time.Duration { n, _ := strconv.ParseInt(v, 10, 64); return time.Duration(n) * time.Second }
		switch k {
		case "minute_retention_seconds":
			st.Known, st.MinuteRetention = true, secs()
		case "hour_retention_seconds":
			st.HourRetention = secs()
		case "event_retention_seconds":
			st.EventRetention = secs()
		case "regions":
			st.Regions = v == "true"
		case "evicted_before":
			st.EvictedBefore, _ = time.Parse(time.RFC3339, v)
		}
	}
	return st, SafeError(rows.Err())
}

// TrafficCounters sums the counters of the rows in scope, by row time, in
// the database: no row's tables are read.
func (rd *Reader) TrafficCounters(ctx context.Context, sc traffic.Scope, hourly bool, from, to time.Time) ([]TimedCounters, error) {
	if sc.Empty() || !from.Before(to) {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	table, col := trafficTable(hourly)
	args := []any{from, to}
	q := `SELECT t, array_agg(v ORDER BY i) FROM (SELECT ` + col + ` AS t, i, sum(v)::bigint AS v FROM ` + table +
		`, unnest(c) WITH ORDINALITY AS u(v, i) WHERE ` + col + ` >= $1 AND ` + col + ` < $2 AND ` + scopeFilter(sc, col, &args) +
		` GROUP BY ` + col + `, i) x GROUP BY t ORDER BY t`
	rows, err := rd.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, SafeError(err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (TimedCounters, error) {
		var tc TimedCounters
		var c []int64
		err := row.Scan(&tc.Time, &c)
		tc.C = traffic.FromSlice(c)
		return tc, err
	})
	return out, SafeError(err)
}

// TrafficRows reads the rows in scope one by one, with what want asks for,
// so that a merge holds the merge and not every row.
func (rd *Reader) TrafficRows(ctx context.Context, sc traffic.Scope, hourly bool, from, to time.Time, want Want, fn func(TrafficRow) error) error {
	if sc.Empty() || !from.Before(to) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	table, col := trafficTable(hourly)
	cols := col + ", gateway, namespace, route, c"
	// What is not wanted is read as a NULL of its type: the tables are the
	// bulk of a row.
	opt := func(on bool, name, typ string) {
		if on {
			cols += ", " + name
		} else {
			cols += ", NULL::" + typ
		}
	}
	opt(want.Extras, "extras", "jsonb")
	opt(hourly && want.Tops, "tops", "jsonb")
	opt(hourly && want.Regions, "regions", "jsonb")
	opt(hourly && want.Sketches, "addresses", "bytea")
	opt(hourly && want.Sketches, "visitors", "bytea")
	args := []any{from, to}
	rows, err := rd.pool.Query(ctx, `SELECT `+cols+` FROM `+table+` WHERE `+col+` >= $1 AND `+col+` < $2 AND `+scopeFilter(sc, col, &args)+` ORDER BY `+col, args...)
	if err != nil {
		return SafeError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var r TrafficRow
		var c []int64
		var extras, tops, regions, addresses, visitors []byte
		if err := rows.Scan(&r.Time, &r.Gateway, &r.Namespace, &r.Route, &c, &extras, &tops, &regions, &addresses, &visitors); err != nil {
			return SafeError(err)
		}
		r.C = traffic.FromSlice(c)
		if err := decodeHour(&r.Hour, extras, tops, regions, addresses, visitors); err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return SafeError(rows.Err())
}

// TrafficPresence reads the presence maps of the hours from from to to, of
// the gateways given, or of all with all.
func (rd *Reader) TrafficPresence(ctx context.Context, gateways []string, all bool, from, to time.Time) ([]traffic.Presence, error) {
	if !all && len(gateways) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	rows, err := rd.pool.Query(ctx, `SELECT hour, gateway, instance, bits, folded FROM traffic_presence
		WHERE hour >= $1 AND hour < $2 AND ($3 OR gateway = ANY($4::text[]))`, from.Truncate(time.Hour), to, all, gateways)
	if err != nil {
		return nil, SafeError(err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (traffic.Presence, error) {
		var p traffic.Presence
		var bits, folded int64
		err := row.Scan(&p.Hour, &p.Gateway, &p.Instance, &bits, &folded)
		p.Bits, p.Folded = uint64(bits), uint64(folded)
		return p, err
	})
	return out, SafeError(err)
}

// TrafficRates reads the 5-second rows since since, of the gateways given
// or all; the API keeps those of the scope.
func (rd *Reader) TrafficRates(ctx context.Context, gateways []string, all bool, since time.Time) ([]traffic.RateRow, error) {
	if !all && len(gateways) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	rows, err := rd.pool.Query(ctx, `SELECT slot, gateway, namespace, route, requests, blocked, instances FROM traffic_rate
		WHERE slot >= $1 AND ($2 OR gateway = ANY($3::text[]))`, since, all, gateways)
	if err != nil {
		return nil, SafeError(err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (traffic.RateRow, error) {
		var r traffic.RateRow
		return r, row.Scan(&r.Slot, &r.Gateway, &r.Namespace, &r.Route, &r.Requests, &r.Blocked, &r.Instances)
	})
	return out, SafeError(err)
}

// Attackers counts blocked-kind events by client address: blocked or
// flagged decisions, and what the module refused unjudged.
func (rd *Reader) Attackers(ctx context.Context, sc traffic.Scope, from, to time.Time, limit int) ([]Attacker, error) {
	if sc.Empty() || !from.Before(to) {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	args := []any{from, to, limit}
	q := `SELECT client, count(*), max(time), (array_agg(region::text ORDER BY time DESC) FILTER (WHERE region IS NOT NULL))[1]
		FROM events WHERE time >= $1 AND time < $2 AND client IS NOT NULL AND client <> ''
		AND ((type = 'decision' AND outcome IN ('blocked', 'flagged')) OR (type = 'uninspected' AND status IS NOT NULL))
		AND ` + scopeFilter(sc, "time", &args) + ` GROUP BY client ORDER BY count(*) DESC, client LIMIT $3`
	rows, err := rd.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, SafeError(err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Attacker, error) {
		var a Attacker
		var region *string
		if err := row.Scan(&a.Address, &a.Events, &a.LastSeen, &region); err != nil {
			return a, err
		}
		if region != nil {
			_ = json.Unmarshal([]byte(*region), &a.Region)
		}
		return a, nil
	})
	return out, SafeError(err)
}
