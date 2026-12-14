package challenge

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/bits"
	"strings"
	"time"

	"crypto/hmac"
)

// challengePayload is what a challenge carries, signed: the client cannot
// change the difficulty, the expiry or the binding.
type challengePayload struct {
	V    int    `json:"v"`
	N    string `json:"n"`
	Iat  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
	Host string `json:"host"`
	Net  string `json:"net"`
	D    int    `json:"d"`
}

var challengeFields = []string{"v", "n", "iat", "exp", "host", "net", "d"}

const (
	// MinDifficulty and MaxDifficulty bound the leading zero bits asked for.
	MinDifficulty = 8
	MaxDifficulty = 24
	maxNonce      = 64
	maxChallenge  = 512
)

// IssueChallenge makes a challenge for b. The MAC covers "c1." and the
// rest, so a challenge can never pass for a pass ("v1.").
func IssueChallenge(k Key, b Binding, difficulty int, now time.Time, ttl time.Duration) (string, error) {
	if difficulty < MinDifficulty || difficulty > MaxDifficulty {
		return "", errors.New("difficulty out of range")
	}
	var n [16]byte
	if _, err := rand.Read(n[:]); err != nil {
		return "", err
	}
	payload, err := json.Marshal(challengePayload{V: 1, N: base64.RawURLEncoding.EncodeToString(n[:]), Iat: now.Unix(),
		Exp: now.Add(ttl).Unix(), Host: b.Host, Net: b.Net.String(), D: difficulty})
	if err != nil {
		return "", err
	}
	signed := challengeVersion + "." + k.ID + "." + base64.RawURLEncoding.EncodeToString(payload)
	return signed + "." + base64.RawURLEncoding.EncodeToString(mac(k.Secret, signed)), nil
}

// Solved is a checked answer: the challenge's own random id, for the
// record that keeps it from being used twice, and when it expires.
type Solved struct {
	ID      string
	Expires time.Time
}

// CheckAnswer verifies a challenge under either key and the nonce that
// solves it, for a request bound to b. A challenge asking for less than
// minDifficulty is refused: one issued before the difficulty was raised,
// or by a replica not yet updated, is not worth a pass.
func CheckAnswer(challenge, nonce string, keys []Key, b Binding, now time.Time, minDifficulty int) (Solved, error) {
	if len(challenge) > maxChallenge || len(nonce) == 0 || len(nonce) > maxNonce || strings.Trim(nonce, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
		return Solved{}, errors.New("malformed")
	}
	parts := strings.Split(challenge, ".")
	if len(parts) != 4 || parts[0] != challengeVersion {
		return Solved{}, errors.New("not a challenge")
	}
	key, ok := findKey(keys, parts[1])
	if !ok {
		return Solved{}, errors.New("unknown key")
	}
	sig, err := decodeB64(parts[3])
	if err != nil || !hmac.Equal(sig, mac(key.Secret, strings.Join(parts[:3], "."))) {
		return Solved{}, errors.New("bad MAC")
	}
	raw, err := decodeB64(parts[2])
	if err != nil {
		return Solved{}, errors.New("bad payload")
	}
	var p challengePayload
	if err := strictFields(raw, challengeFields, &p); err != nil || p.V != 1 || p.D < MinDifficulty || p.D > MaxDifficulty {
		return Solved{}, errors.New("bad payload")
	}
	switch {
	case now.Unix() > p.Exp:
		return Solved{}, errors.New("expired")
	case p.D < minDifficulty:
		return Solved{}, errors.New("easier than the current difficulty")
	case p.Host != b.Host || p.Net != b.Net.String():
		return Solved{}, errors.New("bound to another host or network")
	case leadingZeroBits(sha256.Sum256([]byte(challenge+":"+nonce))) < p.D:
		return Solved{}, errors.New("wrong answer")
	}
	return Solved{ID: p.N, Expires: time.Unix(p.Exp, 0)}, nil
}

func leadingZeroBits(sum [32]byte) int {
	n := 0
	for _, b := range sum {
		if b != 0 {
			return n + bits.LeadingZeros8(b)
		}
		n += 8
	}
	return n
}

func sha256Sum(s string) [32]byte { return sha256.Sum256([]byte(s)) }
