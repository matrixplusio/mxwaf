package eventstore

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const releaseEvent = `{"version":1,"type":"release","time":"2026-11-01T12:00:00.000Z","network":"198.51.100.0/24","before":1761999990,"bans":2,"challenges":1}`

func TestParseKeepsReleases(t *testing.T) {
	r, err := Parse([]byte(releaseEvent), "infra.edge", t0, true)
	if err != nil {
		t.Fatal(err)
	}
	var got ReleaseReport
	if err := json.Unmarshal(r.Release, &got); err != nil {
		t.Fatal(err)
	}
	if got != (ReleaseReport{Network: "198.51.100.0/24", Before: 1761999990, Bans: 2, Challenges: 1}) {
		t.Errorf("%+v", got)
	}
	// The gateway's, not a request's: no namespace or route, whatever it
	// claims, and kept as anything out of the ordinary is.
	if r.Type != "release" || r.Gateway != "infra.edge" || r.Namespace != "" || r.Route != "" || r.Path != "" || r.Client != nil ||
		!r.security || r.blocked() || string(r.Signals) != "[]" || r.Rate != nil || r.Detail != nil {
		t.Errorf("%+v", r)
	}
	claimed := strings.Replace(releaseEvent, `"bans"`, `"namespace":"shop","route":"web","path":"/x","bans"`, 1)
	if r, err := Parse([]byte(claimed), "g", t0, false); err != nil || r.Namespace != "" || r.Route != "" || r.Path != "" {
		t.Errorf("claims kept: %+v %v", r, err)
	}
	// The numbers are the sender's, and bounded; the network is written as
	// this side writes it.
	odd := `{"version":1,"type":"release","time":"2026-11-01T12:00:00Z","network":"2001:DB8:0::/48","before":-5,"bans":99999999999,"challenges":-1}`
	r, err = Parse([]byte(odd), "g", t0, false)
	if err != nil {
		t.Fatal(err)
	}
	got = ReleaseReport{}
	_ = json.Unmarshal(r.Release, &got)
	if got != (ReleaseReport{Network: "2001:db8::/48", Before: 0, Bans: 1<<32 - 1, Challenges: 0}) {
		t.Errorf("%+v", got)
	}
	huge := strings.Replace(odd, "-5", "18446744073709551615", 1)
	if _, err := Parse([]byte(huge), "g", t0, false); err == nil {
		t.Error("a time past 64 bits signed accepted")
	}
	big := strings.Replace(odd, "-5", "9007199254740993", 1)
	r, err = Parse([]byte(big), "g", t0, false)
	if err != nil {
		t.Fatal(err)
	}
	got = ReleaseReport{}
	_ = json.Unmarshal(r.Release, &got)
	if got.Before != maxBefore {
		t.Errorf("before %d", got.Before)
	}
}

// Without what a release says, the event says nothing: it is refused, and so
// counted as invalid, rather than stored half.
func TestParseRefusesBrokenReleases(t *testing.T) {
	for name, raw := range map[string]string{
		"no network":       strings.Replace(releaseEvent, `"network":"198.51.100.0/24",`, "", 1),
		"no before":        strings.Replace(releaseEvent, `"before":1761999990,`, "", 1),
		"no bans":          strings.Replace(releaseEvent, `"bans":2,`, "", 1),
		"no challenges":    strings.Replace(releaseEvent, `,"challenges":1`, "", 1),
		"not a network":    strings.Replace(releaseEvent, "198.51.100.0/24", "example.com", 1),
		"host bits":        strings.Replace(releaseEvent, "198.51.100.0/24", "198.51.100.1/24", 1),
		"bare address":     strings.Replace(releaseEvent, "198.51.100.0/24", "198.51.100.1", 1),
		"text where a num": strings.Replace(releaseEvent, `"bans":2`, `"bans":"2"`, 1),
		"null network":     strings.Replace(releaseEvent, `"198.51.100.0/24"`, "null", 1),
		"too old":          strings.Replace(releaseEvent, "2026-11-01T12:00:00.000Z", "2026-11-01T10:00:00.000Z", 1),
		"other version":    strings.Replace(releaseEvent, `"version":1`, `"version":2`, 1),
	} {
		if r, err := Parse([]byte(raw), "g", t0, false); err == nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// The column is added to tables made before, written, and granted to the
// reader as the other columns are.
func TestReleaseColumn(t *testing.T) {
	if !strings.Contains(schema, "ALTER TABLE events ADD COLUMN IF NOT EXISTS release jsonb;") || !slices.Contains(copyColumns, "release") {
		t.Error("no release column")
	}
	if !strings.Contains(listSQL, ", rate, release, region\n") || !strings.Contains(filter, "$6 = 'release' AND type = 'release'") {
		t.Error("not read")
	}
	// The reader is granted every column the list reads, and never detail.
	granted := strings.Split(readerColumns, ", ")
	selected := strings.Fields(strings.ReplaceAll(strings.TrimPrefix(strings.Split(listSQL, "FROM")[0], "SELECT"), ",", " "))
	for _, col := range selected {
		if !slices.Contains(granted, col) {
			t.Errorf("%s read but not granted", col)
		}
	}
	if slices.Contains(granted, "detail") || !slices.Contains(granted, "release") {
		t.Error(readerColumns)
	}
}

func TestWriteAndQueryReleases(t *testing.T) {
	s, rd, m := testStores(t)
	now := time.Now().UTC()
	at := now.Format(time.RFC3339Nano)
	var rows []*Row
	for _, raw := range []string{
		strings.Replace(releaseEvent, "2026-11-01T12:00:00.000Z", at, 1),
		fmt.Sprintf(`{"version":1,"type":"uninspected","time":%q,"namespace":"shop","route":"web","reason":"route-off","path":"/pass"}`, at),
	} {
		row, err := Parse([]byte(raw), "infra.edge", now, false)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	runUntilWritten(t, s, m, rows)
	ctx := context.Background()
	q := Query{Gateways: []string{"infra.edge"}, Kind: KindRelease, Since: now.Add(-time.Minute), Until: now.Add(time.Minute), Limit: 10}
	got, err := rd.ListEvents(ctx, q)
	if err != nil || len(got) != 1 || got[0].Type != "release" || got[0].Release == nil || got[0].Release.Bans != 2 || got[0].Release.Network != "198.51.100.0/24" {
		t.Fatalf("%+v %v", got, err)
	}
	// A tenant missed nothing of its own: a release names no namespace.
	if found, err := rd.Unattributed(ctx, q); err != nil || found {
		t.Errorf("unattributed: %v %v", found, err)
	}
	q.Namespace, q.Tenant = "shop", true
	if got, err := rd.ListEvents(ctx, q); err != nil || len(got) != 0 {
		t.Errorf("tenant: %+v %v", got, err)
	}
}
