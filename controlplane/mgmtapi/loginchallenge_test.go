package mgmtapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/bits"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

// challengeStore is testStore with the challenge side: a count of tries
// the test can set, one key, and the spent ids.
type challengeStore struct {
	*testStore
	mu      sync.Mutex
	tries   int
	keysErr error
	spent   map[string]bool
	logins  int
}

func (c *challengeStore) Login(ctx context.Context, name, password, source string) (accounts.Account, string, error) {
	c.mu.Lock()
	c.logins++
	c.mu.Unlock()
	return c.testStore.Login(ctx, name, password, source)
}

func (c *challengeStore) Reserve(context.Context, string, string) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tries++
	return c.tries, nil
}

func (c *challengeStore) Release(string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tries--
}

func (c *challengeStore) ChallengeKeys(context.Context) ([]accounts.ChallengeKey, error) {
	if c.keysErr != nil {
		return nil, c.keysErr
	}
	return []accounts.ChallengeKey{{ID: "k1", Secret: []byte(strings.Repeat("s", 32))}}, nil
}

func (c *challengeStore) SpendChallenge(_ context.Context, id string, _ time.Time) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.spent[id] {
		return false, nil
	}
	c.spent[id] = true
	return true, nil
}

func challengeServer(t *testing.T, audit *[]string) (*challengeStore, func(method, target string, a asked) (int, map[string]any)) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	store := &challengeStore{testStore: testAccounts(), spent: map[string]bool{}}
	h := mustHandler(t, Config{
		Authn: fakeAuthn{}, Authz: fakeAuthz{}, Reader: fake.NewClientBuilder().WithScheme(scheme).Build(),
		Forwarder: &fakeForwarder{}, Audit: recorder{audit}, Accounts: store, Log: logr.Discard(),
	})
	return store, func(method, target string, a asked) (int, map[string]any) {
		a.contentType, a.origin = "application/json", "https://cp.test"
		w := ask(h, method, target, a)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
}

// solve finds a nonce as the page's worker does.
func solve(t *testing.T, challenge string, difficulty int) string {
	t.Helper()
	for i := 0; i < 1<<26; i++ {
		nonce := strconv.FormatInt(int64(i), 36)
		sum := sha256.Sum256([]byte(challenge + ":" + nonce))
		n := 0
		for _, b := range sum {
			if b != 0 {
				n += bits.LeadingZeros8(b)
				break
			}
			n += 8
		}
		if n >= difficulty {
			return nonce
		}
	}
	t.Fatal("no answer")
	return ""
}

func signInBody(name, password, challenge, nonce string) string {
	b, _ := json.Marshal(map[string]string{"name": name, "password": password, "challenge": challenge, "nonce": nonce})
	return string(b)
}

func TestSignInChallengedAfterFailures(t *testing.T) {
	var audit []string
	store, call := challengeServer(t, &audit)

	// Below the threshold nothing is asked.
	store.tries = challengeAfter - 1
	if code, _ := call("POST", sessionPath, asked{body: `{"name":"admin","password":"` + testPassword + `"}`}); code != 200 {
		t.Fatalf("below: %d", code)
	}

	store.tries = challengeAfter
	before := store.logins
	code, body := call("POST", sessionPath, asked{body: `{"name":"admin","password":"` + testPassword + `"}`})
	if code != 428 || body["type"] != challengeRequired || body["difficulty"] != float64(challengeBits) {
		t.Fatalf("asked: %d %v", code, body)
	}
	if store.logins != before {
		t.Fatal("the password was checked before the challenge")
	}
	ch := body["challenge"].(string)
	nonce := solve(t, ch, challengeBits)

	// A wrong answer, or the answer for another account, gets a new one.
	if code, _ := call("POST", sessionPath, asked{body: signInBody("admin", testPassword, ch, nonce+"x")}); code != 428 {
		t.Errorf("wrong answer: %d", code)
	}
	if code, _ := call("POST", sessionPath, asked{body: signInBody("viewer", testPassword, ch, nonce)}); code != 428 {
		t.Errorf("another account's: %d", code)
	}
	if store.logins != before {
		t.Fatal("a password was checked without a solved challenge")
	}
	if code, _ := call("POST", sessionPath, asked{body: signInBody("admin", testPassword, ch, nonce)}); code != 200 {
		t.Fatalf("solved: %d", code)
	}
	if store.tries != challengeAfter+1 {
		t.Errorf("the answered try is counted, the turned-away ones given back: %d", store.tries)
	}
	// Once only.
	store.tries = challengeAfter
	if code, _ := call("POST", sessionPath, asked{body: signInBody("admin", testPassword, ch, nonce)}); code != 428 {
		t.Errorf("replayed: %d", code)
	}
	for _, line := range audit {
		if strings.Contains(line, ch) || strings.Contains(line, `"nonce"`) {
			t.Errorf("the audit holds the challenge: %s", line)
		}
	}
	var outcomes []string
	for _, line := range audit {
		if strings.Contains(line, "sign-in challenge") {
			var f map[string]any
			_ = json.Unmarshal([]byte(line), &f)
			outcomes = append(outcomes, f["outcome"].(string))
		}
	}
	if strings.Join(outcomes, ",") != "required,invalid,invalid,passed,replayed" {
		t.Errorf("outcomes %v", outcomes)
	}
}

func TestChallengeHardensAndCaps(t *testing.T) {
	for failures, want := range map[int]int{0: 0, 2: 0, 3: challengeBits, 4: challengeBits + 1, 9: maxChallengeBits, 500: maxChallengeBits} {
		if got := challengeDifficulty(failures); got != want {
			t.Errorf("%d failures: %d, want %d", failures, got, want)
		}
	}
	store, call := challengeServer(t, &[]string{})
	store.tries = 5
	_, body := call("POST", sessionPath, asked{body: `{"name":"admin","password":"x"}`})
	ch := body["challenge"].(string)
	// The failures went up meanwhile: an answer to the easier one is not enough.
	nonce := solve(t, ch, challengeBits+2)
	store.tries = 7
	if code, _ := call("POST", sessionPath, asked{body: signInBody("admin", testPassword, ch, nonce)}); code != 428 {
		t.Errorf("easier than now: %d", code)
	}
}

func TestChallengeWithoutKeysRefuses(t *testing.T) {
	store, call := challengeServer(t, &[]string{})
	store.tries = challengeAfter
	store.keysErr = errors.New("database down")
	code, body := call("POST", sessionPath, asked{body: `{"name":"admin","password":"` + testPassword + `"}`})
	if code != 503 || !strings.Contains(body["detail"].(string), "accounts unlock") {
		t.Fatalf("%d %v", code, body)
	}
	if store.logins != 0 {
		t.Error("signed in without a challenge")
	}
}

func TestUnknownNameIsNotBound(t *testing.T) {
	store, call := challengeServer(t, &[]string{})
	store.tries = challengeAfter
	long := strings.Repeat("p", 2000)
	code, body := call("POST", sessionPath, asked{body: `{"name":"` + long + `","password":"x"}`})
	if code != 428 || strings.Contains(body["challenge"].(string), "ppp") {
		t.Fatalf("%d", code)
	}
}

func TestPasswordChangeChallenged(t *testing.T) {
	store, call := challengeServer(t, &[]string{})
	store.tries = challengeAfter
	csrf := accounts.CSRFToken(testSession)
	change := func(ch, nonce string) (int, map[string]any) {
		b, _ := json.Marshal(map[string]string{"current": "wrong", "new": "a fresh cobalt lantern", "challenge": ch, "nonce": nonce})
		return call("PUT", passwordPath, asked{session: testSession, csrf: csrf, body: string(b)})
	}
	code, body := change("", "")
	if code != 428 {
		t.Fatalf("%d", code)
	}
	// A sign-in challenge does not do for a password change.
	_, signIn := call("POST", sessionPath, asked{body: `{"name":"admin","password":"x"}`})
	sch := signIn["challenge"].(string)
	if code, _ := change(sch, solve(t, sch, challengeBits)); code != 428 {
		t.Errorf("a sign-in challenge for a change: %d", code)
	}
	ch := body["challenge"].(string)
	if code, _ := change(ch, solve(t, ch, challengeBits)); code == 428 {
		t.Errorf("solved: %d", code)
	}
}

// Tries arriving together: the count is taken before the check, so no more
// than the free ones reach a password.
func TestChallengeHoldsUnderConcurrency(t *testing.T) {
	store, call := challengeServer(t, &[]string{})
	var wg sync.WaitGroup
	codes := make(chan int, 50)
	for range 50 {
		wg.Go(func() {
			code, _ := call("POST", sessionPath, asked{body: `{"name":"admin","password":"not it at all"}`})
			codes <- code
		})
	}
	wg.Wait()
	close(codes)
	n := map[int]int{}
	for c := range codes {
		n[c]++
	}
	// The limits per source turn most away first; what gets past them is
	// asked for a challenge once the free tries are taken.
	if store.logins > challengeAfter || n[428] == 0 || n[428]+n[429]+store.logins != 50 {
		t.Errorf("%d passwords looked at, codes %v", store.logins, n)
	}
}

// Walk 2026-12-21: being handed a challenge and solving it are steps of a
// sign-in, not refusals; only wrong and replayed answers reach the
// database's copy. Standard output keeps all four.
func TestChallengeStepsStayOutOfTheCopy(t *testing.T) {
	var out bytes.Buffer
	log := NewAuditLog(NewJSONLines(&out), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	s := &server{cfg: Config{Audit: log, Log: logr.Discard()}}
	r := httptest.NewRequest("POST", sessionPath, nil)
	for _, o := range []string{"required", "passed", "invalid", "replayed"} {
		s.recordChallenge(r, purposeSignIn, "admin", "192.0.2.1", o)
	}
	var copied []string
	for len(log.queue) > 0 {
		row := <-log.queue
		var f map[string]any
		_ = json.Unmarshal(row.Record, &f)
		copied = append(copied, f["outcome"].(string))
	}
	if strings.Join(copied, ",") != "invalid,replayed" {
		t.Errorf("copied %v", copied)
	}
	if n := strings.Count(out.String(), "sign-in challenge"); n != 4 {
		t.Errorf("standard output has %d of 4", n)
	}
}

// Walk 2026-12-21: a write's record says where the spec changed, never
// what to.
func TestWriteAuditSaysWhereItChanged(t *testing.T) {
	var lines []string
	s := &server{cfg: Config{Audit: recorder{&lines}, Log: logr.Discard()}}
	r := httptest.NewRequest("PUT", "/api/v1/settings/login-security", nil)
	s.audit(r, auditRecord{op: opReplace, resource: loginSecurityResource, before: []byte(`{"minPasswordLength":12,"idle":30}`),
		after: []byte(`{"minPasswordLength":10,"idle":30}`)}, 200, "applied")
	if len(lines) != 1 || !strings.Contains(lines[0], `"changes":["minPasswordLength: changed"]`) {
		t.Errorf("%v", lines)
	}
}
