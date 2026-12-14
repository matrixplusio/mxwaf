package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestAccountsCommandArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"unlock"}, {"delete", "admin"}, {"unlock", "Bad Name"}, {"unlock", "a", "b"}} {
		var out bytes.Buffer
		if code := accountsCommand(args, strings.NewReader(""), &out); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
	var out bytes.Buffer
	if code := accountsCommand([]string{"-dsn-file", "/nonexistent", "unlock", "admin"}, strings.NewReader(""), &out); code != 1 {
		t.Errorf("no connection string: %d", code)
	}
}

func TestParsePrefixes(t *testing.T) {
	got, err := parsePrefixes(" 10.0.0.0/8, fd00::1/8 ,")
	if err != nil || len(got) != 2 || got[1].String() != "fd00::/8" {
		t.Errorf("%v %v", got, err)
	}
	for _, bad := range []string{"10.0.0.1", "x/8", "10.0.0.0/33", "0.0.0.0/0", "::/0", "::ffff:10.0.0.0/104"} {
		if _, err := parsePrefixes(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
