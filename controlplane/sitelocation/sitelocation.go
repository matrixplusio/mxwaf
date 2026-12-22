// Package sitelocation is where the sites behind a gateway are, for the
// dashboard's map. It changes nothing the gateway does: it is shown, and a
// gateway without one draws no point.
package sitelocation

import (
	"fmt"
	"math"
	"regexp"
	"unicode/utf8"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
)

// MaxName bounds the name shown beside the point, in characters.
const MaxName = 64

// Location is a named point. The console picks it from a list of cities;
// any point is accepted.
type Location struct {
	// Name is shown beside the point, one line.
	Name string `json:"name"`
	// Country is ISO 3166-1 alpha-2, optional.
	Country string `json:"country,omitempty"`
	// Lat and Lon are degrees.
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

var country = regexp.MustCompile(`^[A-Z]{2}$`)

// Problems lists what is wrong with a location, none for a good one.
func (l Location) Problems() []string {
	var out []string
	switch {
	case l.Name == "":
		out = append(out, "location.name is required")
	case !utf8.ValidString(l.Name):
		out = append(out, "location.name is not UTF-8")
	default:
		for _, r := range l.Name {
			// The same text rules as the visitor pages': the name ends up
			// in a page beside text an administrator did not write.
			if appearance.Refused(r) || r == '\n' {
				out = append(out, "location.name holds a control or bidirectional formatting character")
				break
			}
		}
		if n := utf8.RuneCountInString(l.Name); n > MaxName {
			out = append(out, fmt.Sprintf("location.name is at most %d characters, got %d", MaxName, n))
		}
	}
	if l.Country != "" && !country.MatchString(l.Country) {
		out = append(out, "location.country is two capital letters (ISO 3166-1)")
	}
	if math.IsNaN(l.Lat) || l.Lat < -90 || l.Lat > 90 {
		out = append(out, "location.lat is from -90 to 90")
	}
	if math.IsNaN(l.Lon) || l.Lon < -180 || l.Lon > 180 {
		out = append(out, "location.lon is from -180 to 180")
	}
	return out
}
