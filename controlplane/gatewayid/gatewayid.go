// Package gatewayid is the identity of a Gateway's proxies: the common name
// of their client certificate, and how what a proxy claims is checked against
// it. The control plane's xDS server and the event store both check it; it is
// apart from both, and from provisioning, so that neither carries the other's
// dependencies.
package gatewayid

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"strings"
)

// MaxKey is the longest key a proxy may claim: a DNS subdomain. A Gateway
// whose namespace and name together are longer is given a shortened key
// that cannot be read back, so it gets no proxies.
const MaxKey = 253

// Header carries, from a gateway's events sidecar to the event store, the
// gateway (its key) the batch's events are of.
const Header = "Mxwaf-Gateway"

// prefix marks a hash common name; it holds no dot, so it is never a
// namespace.name.
const prefix = "gw-"

// cnEncoding writes the whole digest in 52 characters, so that "gw-" and it
// fit the 64 a common name may hold.
var cnEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Hash is the value standing for a Gateway in object names and labels. It
// is not its identity: see CommonName.
func Hash(namespace, name string) string {
	sum := sha256.Sum256([]byte(namespace + "/" + name))
	// 8 bytes keep two Gateways' objects apart once the readable part is
	// cut; a collision there costs only the objects, which are checked.
	return hex.EncodeToString(sum[:8])
}

// CommonName is the client certificate's common name of a Gateway's
// proxies: fixed in length, whatever the Gateway is called. It carries the
// whole sha256, not Hash: it decides which Gateway's configuration and keys
// a proxy gets, and a tenant chooses its Gateway's name freely, so it could
// search offline for a name whose 64-bit hash is another's and have the
// control plane issue it that Gateway's certificate. 256 bits put that
// search out of reach.
func CommonName(namespace, name string) string {
	sum := sha256.Sum256([]byte(namespace + "/" + name))
	return prefix + cnEncoding.EncodeToString(sum[:])
}

// hashShaped says whether a name has the form of a hash common name, this
// one's or the earlier 16 hexadecimal digits: no gateway is claimed by such
// a name, so that nothing is filed under one nobody can ask for.
func hashShaped(s string) bool {
	h, ok := strings.CutPrefix(s, prefix)
	if !ok {
		return false
	}
	switch len(h) {
	case 16:
		return strings.Trim(h, "0123456789abcdef") == ""
	case 52:
		return strings.Trim(h, "abcdefghijklmnopqrstuvwxyz234567") == ""
	}
	return false
}

// Parse reads a key, namespace.name, back into its two parts. A namespace
// holds no dot, so the first one splits it. Anything else than a DNS label,
// a dot and a DNS subdomain is refused: the key comes from the proxy.
func Parse(key string) (namespace, name string, ok bool) {
	if len(key) > MaxKey {
		return "", "", false
	}
	namespace, name, found := strings.Cut(key, ".")
	if !found || !label(namespace) || !subdomain(name) {
		return "", "", false
	}
	return namespace, name, true
}

// Matches says whether a verified common name is that of the gateway
// claimed, in one of two forms only: the hash of the Gateway the claim names
// (namespace.name), or the claim itself, byte for byte (file mode's names,
// and certificates issued before the hash). A hash common name holds no dot
// and a namespace.name always does, so the two cannot stand for each other.
// The claim comes from the client and the certificate is verified: only the
// certificate's issuer can make the two agree, so it must issue nothing a
// tenant asks for.
func Matches(commonName, claimed string) bool {
	if !ValidName(claimed) {
		return false
	}
	if commonName == claimed {
		return true
	}
	namespace, name, ok := Parse(claimed)
	return ok && commonName == CommonName(namespace, name)
}

// ValidName says whether a gateway may be claimed under this name: a DNS
// subdomain of at most MaxKey characters, as file mode's names and
// namespace.name keys are, and not of a hash common name's form.
func ValidName(s string) bool { return subdomain(s) && !hashShaped(s) }

func label(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0 && i < len(s)-1) {
			return false
		}
	}
	return true
}

func subdomain(s string) bool {
	if s == "" || len(s) > MaxKey {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !label(l) {
			return false
		}
	}
	return true
}
