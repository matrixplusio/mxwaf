package snapshot

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

func keySet(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	out, _ := json.Marshal(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "n": b64(k.N.Bytes()), "e": b64([]byte{1, 0, 1})}}})
	return string(out)
}

// Once a gateway checks tokens, a policy changing (another issuer, keys
// rotated) changes the JWT configuration alone, not the listener, whose
// connections would otherwise be drained.
func TestJWTChangeLeavesTheListener(t *testing.T) {
	with := func(issuer, keys string) *Snapshot {
		in := input(system)
		in.Gateway.Listeners[0].Routes[0].Auth = &envoycfg.RouteAuth{JWT: &envoycfg.JWTAuth{Policy: "shop.p", Providers: []envoycfg.JWTProvider{{
			Name: "idp", Issuer: issuer, Audiences: []string{"shop"}, LocalJWKS: keys}}}}
		s, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	keys := keySet(t)
	a, b, c := with("https://a.example.com", keys), with("https://b.example.com", keys), with("https://a.example.com", keySet(t))
	if len(a.Resources.Extensions) != 1 || len(a.Versions.Extensions) != 64 {
		t.Fatalf("%+v", a.Versions)
	}
	for _, other := range []*Snapshot{b, c} {
		if other.Versions.Listeners != a.Versions.Listeners || listenerBytes(t, other) != listenerBytes(t, a) ||
			other.Versions.Extensions == a.Versions.Extensions || other.Version == a.Version {
			t.Errorf("%+v from %+v", other.Versions, a.Versions)
		}
	}
	base, err := Build(input(system))
	if err != nil {
		t.Fatal(err)
	}
	if len(base.Resources.Extensions) != 0 || base.Versions.Extensions == "" {
		t.Errorf("%+v", base.Versions)
	}
}
