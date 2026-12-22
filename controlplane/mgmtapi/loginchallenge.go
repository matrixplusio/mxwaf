package mgmtapi

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/challenge"
)

// Sign-ins after failures carry a solved proof-of-work challenge
// (docs/design/ui-accounts.md, "Challenge after failures"). It is checked
// before the password is: guessing costs the guesser work first, and the
// hashes stay for those who did it.

const (
	// challengeAfter failures for the account or from the source, a
	// challenge is asked for.
	challengeAfter = 3
	// The leading zero bits asked for: challengeBits at challengeAfter, one
	// more per failure past it, up to maxChallengeBits. The cap is about
	// seven seconds in a browser (user 2026-12-21): native code solves it in
	// well under a second, so more bits cost the owner far more than a
	// guesser, whom the lock, the limit per source and two-step stop.
	challengeBits    = 16
	maxChallengeBits = 20
	challengeTTL     = 2 * time.Minute
	// challengeRequired is the type of the 428 that asks for one.
	challengeRequired = "challenge-required"
	// What a sign-in challenge binds besides the source: kept apart from
	// the visitors' challenges by the key, and from each other by these.
	purposeSignIn   = "sign-in"
	purposePassword = "password"
)

// noChallengeKeys is the 503 detail when challenges cannot be made: the way
// back in does not go through them.
const noChallengeKeys = "sign-ins are being challenged after failures, and the challenge is unavailable; " +
	"an administrator can let the account in with: mxwaf-controlplane accounts unlock NAME"

// challengeAnswer is what a sign-in or password change carries once asked.
type challengeAnswer struct {
	Challenge string `json:"challenge"`
	Nonce     string `json:"nonce"`
}

func challengeDifficulty(failures int) int {
	if failures < challengeAfter {
		return 0
	}
	return min(challengeBits+failures-challengeAfter, maxChallengeBits)
}

// sourceNet is the source a challenge is bound to: the address itself, or
// for IPv6 the /64 loginSource gives.
func sourceNet(source string) (netip.Prefix, bool) {
	if strings.Contains(source, "/") {
		p, err := netip.ParsePrefix(source)
		return p, err == nil
	}
	a, err := netip.ParseAddr(source)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

// challenged decides whether a sign-in or password change for name from
// source may go on to its password. It counts the try first, atomically,
// and asks for a challenge by that count, so that of tries arriving
// together no more than the free ones reach a password unanswered. When it
// may not go on, the try is given back and it has answered: 428 with a new
// challenge, or 503. When it may, the try stays counted and release, when
// not nil, gives it back if the store turns the try away before the
// password is looked at. The outcome is for the audit: "" when none was
// asked for, else passed, required, invalid or replayed.
func (s *server) challenged(w http.ResponseWriter, r *http.Request, purpose, name, source string, ans challengeAnswer) (ok bool, outcome string, release func()) {
	c, isC := s.cfg.Accounts.(accounts.Challenges)
	if !isC {
		return true, "", nil
	}
	tries, err := c.Reserve(r.Context(), name, source)
	if errors.Is(err, accounts.ErrNoChallenges) {
		return true, "", nil
	}
	if s.busy(w, r, err) {
		return false, "", nil
	}
	if err != nil {
		s.cfg.Log.Error(err, "counting a sign-in", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return false, "", nil
	}
	release = func() { c.Release(name, source) }
	// The failures before this try decide.
	bits := challengeDifficulty(tries - 1)
	if bits == 0 {
		return true, "", release
	}
	turnAway := func(status int, detail string) (bool, string, func()) {
		release()
		problem(w, r, status, detail)
		return false, "", nil
	}
	stored, err := c.ChallengeKeys(r.Context())
	if err != nil {
		s.cfg.Log.Error(err, "reading the sign-in challenge keys", "request", requestID(r))
		return turnAway(http.StatusServiceUnavailable, noChallengeKeys)
	}
	keys := make([]challenge.Key, len(stored))
	for i, k := range stored {
		keys[i] = challenge.Key{ID: k.ID, Secret: k.Secret}
	}
	net, netOK := sourceNet(source)
	if !netOK {
		return turnAway(http.StatusForbidden, "")
	}
	// A name that cannot be an account's is not put into the challenge: it
	// may be long, or a password typed into the wrong box.
	bound := name
	if !accounts.ValidName(name) {
		bound = "-"
	}
	b := challenge.Binding{Host: purpose + ":" + bound, Net: net}
	now := time.Now()
	outcome = "required"
	if ans.Challenge != "" || ans.Nonce != "" {
		outcome = "invalid"
		solved, err := challenge.CheckAnswer(ans.Challenge, ans.Nonce, keys, b, now, bits)
		if err == nil {
			fresh, err := c.SpendChallenge(r.Context(), solved.ID, solved.Expires)
			if errors.Is(err, accounts.ErrBusy) || errors.Is(err, context.DeadlineExceeded) {
				release()
				s.busy(w, r, err)
				return false, "", nil
			}
			if err != nil {
				s.cfg.Log.Error(err, "recording a sign-in challenge", "request", requestID(r))
				return turnAway(http.StatusServiceUnavailable, "")
			}
			if fresh {
				return true, "passed", release
			}
			outcome = "replayed"
		}
	}
	release()
	issued, err := challenge.IssueChallenge(keys[0], b, bits, now, challengeTTL)
	if err != nil {
		s.cfg.Log.Error(err, "making a sign-in challenge", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, noChallengeKeys)
		return false, "", nil
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusPreconditionRequired, map[string]any{
		"type":       challengeRequired,
		"title":      "solve the challenge and send the sign-in again with it",
		"challenge":  issued,
		"difficulty": bits,
	})
	return false, outcome, nil
}

// recordChallenge audits a challenge's outcome, never the challenge or the
// answer themselves.
func (s *server) recordChallenge(r *http.Request, purpose, name, source, outcome string) {
	if outcome == "" {
		return
	}
	// Only a name an account can have: anything else may be a password.
	if !accounts.ValidName(name) {
		name = "-"
	}
	f := map[string]any{"event": "sign-in challenge", "request": requestID(r), "source": source, "account": name, "purpose": purpose, "outcome": outcome}
	// Being handed a challenge and solving it are steps of every sign-in
	// after a failure, not refusals: in the database's copy they buried
	// the records worth reading. Standard output keeps them; a wrong or
	// replayed answer is still copied.
	if outcome == "required" || outcome == "passed" {
		if o, ok := s.cfg.Audit.(interface{ RecordOutputOnly(map[string]any) }); ok {
			o.RecordOutputOnly(f)
			return
		}
	}
	s.record(f)
}
