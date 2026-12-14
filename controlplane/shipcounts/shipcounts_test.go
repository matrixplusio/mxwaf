package shipcounts

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1_800_000_000, 0)

func TestRoundTrip(t *testing.T) {
	r := Report{Instance: "edge-7d9f-abc", Started: now.Add(-time.Hour), Kafka: true, Counts: map[string]uint64{"received": 10, "store_delivered": 9, "store_failed": 1}}
	got, err := Parse(Format(r), now)
	if err != nil || got.Instance != r.Instance || !got.Started.Equal(r.Started) || !got.Kafka || got.Counts["store_failed"] != 1 || len(got.Counts) != 3 {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestParseRefuses(t *testing.T) {
	ok := "v=1;instance=p1;started=" + strconv.FormatInt(now.Unix()-60, 10)
	if _, err := Parse(ok, now); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{
		"empty":            "",
		"too long":         ok + ";received=" + strings.Repeat("1", MaxBytes),
		"no version":       "instance=p1;started=1799999000",
		"other version":    strings.Replace(ok, "v=1", "v=2", 1),
		"no instance":      "v=1;started=1799999000",
		"instance upper":   "v=1;instance=P1;started=1799999000",
		"instance slash":   "v=1;instance=a/b;started=1799999000",
		"instance long":    "v=1;instance=" + strings.Repeat("a", 64) + ";started=1799999000",
		"no start":         "v=1;instance=p1",
		"started ahead":    "v=1;instance=p1;started=" + strconv.FormatInt(now.Add(time.Hour).Unix(), 10),
		"started too old":  "v=1;instance=p1;started=1",
		"started negative": "v=1;instance=p1;started=-5",
		"unknown reason":   ok + ";store_lost=1",
		"repeated key":     ok + ";received=1;received=2",
		"negative count":   ok + ";received=-1",
		"plus sign":        ok + ";received=+1",
		"space":            ok + ";received= 1",
		"fraction":         ok + ";received=1.5",
		"over the bound":   ok + ";received=" + strconv.FormatUint(MaxCount+1, 10),
		"overflow":         ok + ";received=99999999999999999999",
		"hex":              ok + ";received=0x10",
		"kafka 0":          ok + ";kafka=0",
		"no equals":        ok + ";received",
		"trailing part":    ok + ";",
		"newline":          ok + ";received=1\n",
	} {
		if _, err := Parse(v, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRegressed(t *testing.T) {
	prev := Report{Counts: map[string]uint64{"received": 5, "store_failed": 1}}
	if Regressed(prev, Report{Counts: map[string]uint64{"received": 5, "store_failed": 1, "store_delivered": 3}}) {
		t.Error("growth")
	}
	for _, next := range []map[string]uint64{{"received": 4, "store_failed": 1}, {"received": 6}} {
		if !Regressed(prev, Report{Counts: next}) {
			t.Errorf("%v", next)
		}
	}
}

func TestInstance(t *testing.T) {
	for in, want := range map[string]string{"edge-5f9c7-x2": "edge-5f9c7-x2", "Edge_Pod.local": "edgepod.local", "--": "", strings.Repeat("a", 70): strings.Repeat("a", 63)} {
		if got := Instance(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
