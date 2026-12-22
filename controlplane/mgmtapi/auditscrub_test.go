package mgmtapi

import "testing"

// The token's public id and its maker survive; anything else named like a
// credential, including near spellings of those two, does not.
func TestScrubKeepsTokenIdentity(t *testing.T) {
	f := map[string]any{
		"callerToken":          "0123456789abcdef",
		"callerTokenCreatedBy": "admin",
		"calltoken":            "x",
		"CallerToken":          "x",
		"callerTokenSecret":    "x",
		"token":                "x",
		"password":             "x",
		"caller":               "api-token:ci",
	}
	scrub(f)
	if f["callerToken"] != "0123456789abcdef" || f["callerTokenCreatedBy"] != "admin" {
		t.Fatalf("token identity removed: %v", f)
	}
	for _, k := range []string{"calltoken", "CallerToken", "callerTokenSecret", "token", "password"} {
		if _, ok := f[k]; ok {
			t.Errorf("%s kept", k)
		}
	}
	if f["fieldsRemoved"] != 5 || f["caller"] != "api-token:ci" {
		t.Errorf("record: %v", f)
	}
}
