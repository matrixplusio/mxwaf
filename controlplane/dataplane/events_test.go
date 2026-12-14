package dataplane

import (
	"errors"
	"strings"
	"testing"
)

func TestEventLines(t *testing.T) {
	rules := []RuleFile{{Path: "/etc/mxwaf/rules.conf"}}
	for _, c := range []struct {
		events Events
		want   string
	}{
		{Events{}, ""},
		{Events{Log: "stdout"}, "event_log stdout\n"},
		{Events{Log: "/var/log/mxwaf/events.jsonl", Detail: "ids"}, "event_log /var/log/mxwaf/events.jsonl\nevent_detail ids\n"},
		{Events{Log: "stdout", Detail: "full"}, "event_log stdout\nevent_detail full\n"},
		{Events{Log: "unix:/run/mxwaf-events/events/events.sock"}, "event_log unix:/run/mxwaf-events/events/events.sock\n"},
	} {
		got, err := GlobalTextWithEvents(rules, c.events)
		if err != nil {
			t.Fatal(err)
		}
		if want := "version 1\n" + c.want + "rules /etc/mxwaf/rules.conf\n"; got != want {
			t.Errorf("%+v: %q", c.events, got)
		}
	}
	for _, bad := range []Events{
		{Log: "stderr"}, {Log: "events.jsonl"}, {Log: "/var/log/../etc/x"}, {Log: "/var/log/a b"},
		{Log: "/var/log/a\nrules /x"}, {Log: "stdout", Detail: "all"}, {Detail: "ids"},
		{Log: "/" + strings.Repeat("a", 4096)},
		{Log: "unix:events.sock"}, {Log: "unix:/run/../x.sock"}, {Log: "unix:/run/a b"}, {Log: "unix:"}, {Log: "unix:/"},
		{Log: "unix:/" + strings.Repeat("a", 107)},
	} {
		if _, err := GlobalTextWithEvents(rules, bad); !errors.Is(err, ErrBadEvents) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestEventClean(t *testing.T) {
	text, err := GlobalTextWithEvents(DefaultRules, Events{Log: DefaultEventLog, Clean: true})
	if err != nil || !strings.Contains(text, "event_clean on\n") {
		t.Errorf("%v\n%s", err, text)
	}
	text, err = GlobalTextWithEvents(DefaultRules, Events{Log: DefaultEventLog})
	if err != nil || strings.Contains(text, "event_clean") {
		t.Errorf("%v\n%s", err, text)
	}
	if err := (Events{Clean: true}).Validate(); !errors.Is(err, ErrBadEvents) {
		t.Errorf("clean without a log: %v", err)
	}
}
