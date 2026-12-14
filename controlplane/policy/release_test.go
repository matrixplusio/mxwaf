package policy

import "testing"

func TestReleaseNetwork(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.0/24": "203.0.113.0/24", "203.0.113.7": "203.0.113.7/32", "10.1.0.0/16": "10.1.0.0/16",
		"2001:db8::/32": "2001:db8::/32", "2001:db8::1": "2001:db8::1/128", "2001:db8:0:0::/64": "2001:db8::/64",
	} {
		p, problem := ReleaseNetwork(in)
		if problem != "" || p.String() != want {
			t.Errorf("%s: %s %q", in, p, problem)
		}
	}
	// Each the module refuses, and with it the gateway's whole configuration.
	for _, bad := range []string{
		"", " 203.0.113.0/24", "203.0.113.0/24 ", "203.0.113.1/24", "10.0.0.0/15", "0.0.0.0/0", "::/0", "2001:db8::/31",
		"::ffff:203.0.113.0/120", "::ffff:203.0.113.7", "64:ff9b::cb00:7100/120", "64:ff9b::/32", "203.0.113.0/33",
		"203.0.113.0/", "example.com", "fe80::1%eth0", "203.0.113.0/24/1", "2001:db8::/48\n", "203.0.113.07",
	} {
		if p, problem := ReleaseNetwork(bad); problem == "" {
			t.Errorf("%q accepted as %s", bad, p)
		}
	}
}
