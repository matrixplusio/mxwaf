package provision

import (
	"encoding/json"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// withListener parses the sample defaults with a listener layer added.
func withListener(t *testing.T, listener any) (*Defaults, error) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(sampleJSON), &m); err != nil {
		t.Fatal(err)
	}
	m["listener"] = listener
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return Parse(data)
}

func TestDefaultsListener(t *testing.T) {
	d, err := withListener(t, map[string]any{"streamIdleTimeout": "20m", "http2": map[string]any{"maxConcurrentStreams": 50}})
	if err != nil {
		t.Fatal(err)
	}
	s := d.ListenerSettings()
	if s.StreamIdleTimeout == nil || *s.StreamIdleTimeout != 20*time.Minute || s.MaxConcurrentStreams == nil || *s.MaxConcurrentStreams != 50 {
		t.Errorf("settings %+v", s)
	}
	if got := sample(t).ListenerSettings(); got.StreamIdleTimeout != nil || got.MaxConcurrentStreams != nil {
		t.Errorf("no listener layer, settings %+v", got)
	}
	// What the chart writes by default: an empty layer, which changes nothing.
	d, err = withListener(t, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if got := d.ListenerSettings(); got.WithListener(got) != (policy.GatewaySettings{}) {
		t.Errorf("empty layer, settings %+v", got)
	}
}

// Out of range, not a duration, or a key that is not a listener parameter:
// the whole defaults file is refused, as for any of its settings.
func TestDefaultsListenerRefused(t *testing.T) {
	for name, l := range map[string]any{
		"idle above ceiling":   map[string]any{"idleConnectionTimeout": "11m"},
		"window above default": map[string]any{"http2": map[string]any{"connectionWindowBytes": 2 << 20}},
		"not a duration":       map[string]any{"connectTimeout": "soon"},
		"unknown key":          map[string]any{"bufferBytes": 1 << 20},
	} {
		if _, err := withListener(t, l); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func listenerParams(body string) *corev1.ConfigMap {
	return &corev1.ConfigMap{Data: map[string]string{ParametersKey: body}}
}

func TestParametersListener(t *testing.T) {
	p, err := ParseParameters(listenerParams(`{"listener":{"streamIdleTimeout":"20m","requestHeadersTimeout":"5s"}}`))
	if err != nil {
		t.Fatal(err)
	}
	s := p.ListenerSettings
	if s.StreamIdleTimeout == nil || *s.StreamIdleTimeout != 20*time.Minute || s.RequestHeadersTimeout == nil || *s.RequestHeadersTimeout != 5*time.Second {
		t.Errorf("settings %+v", s)
	}
	for name, body := range map[string]string{
		"streams above default": `{"listener":{"http2":{"maxConcurrentStreams":101}}}`,
		"headers timeout high":  `{"listener":{"requestHeadersTimeout":"31s"}}`,
		"unknown key":           `{"listener":{"bufferBytes":1048576}}`,
	} {
		if _, err := ParseParameters(listenerParams(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
