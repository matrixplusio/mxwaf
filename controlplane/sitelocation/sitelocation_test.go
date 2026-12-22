package sitelocation

import (
	"math"
	"strings"
	"testing"
)

func TestProblems(t *testing.T) {
	ok := Location{Name: "香港", Country: "HK", Lat: 22.3193, Lon: 114.1694}
	if p := ok.Problems(); len(p) != 0 {
		t.Fatal(p)
	}
	for name, l := range map[string]Location{
		"no name":   {Lat: 1, Lon: 1},
		"long name": {Name: strings.Repeat("城", MaxName+1)},
		"newline":   {Name: "a\nb"},
		"bidi":      {Name: "a‮b"},
		"country":   {Name: "x", Country: "hk"},
		"lat":       {Name: "x", Lat: 90.5},
		"lon":       {Name: "x", Lon: -181},
		"nan":       {Name: "x", Lat: math.NaN()},
	} {
		if len(l.Problems()) == 0 {
			t.Errorf("%s passed", name)
		}
	}
}
