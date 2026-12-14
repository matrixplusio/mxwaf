package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Every path the gateway sends here reaches the handler; others do not.
func TestRoutes(t *testing.T) {
	reached := ""
	mux := routes(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = r.URL.Path }))
	for path, want := range map[string]bool{
		"/.mxwaf/challenge":     true,
		"/.mxwaf/challenge/new": true,
		"/.mxwaf/queue":         true,
		"/.mxwaf/queue/x":       false,
		"/.mxwaf/challengeXX":   false,
		"/":                     false,
	} {
		reached = ""
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", path+"?r=/a", nil))
		if got := reached == path; got != want {
			t.Errorf("%s: reached=%v, want %v (status %d)", path, got, want, rec.Code)
		}
	}
}
