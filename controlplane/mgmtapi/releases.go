package mgmtapi

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/releases"
)

// ReleaseStore keeps the bans a Gateway's owner asked to lift
// (docs/design/behavior.md, section 12); releases.Store is the cluster's.
type ReleaseStore interface {
	// List returns the releases still kept.
	List(ctx context.Context, gw types.NamespacedName) ([]dataplane.Release, error)
	// Release stores one, dated by the store's own clock, and returns it.
	Release(ctx context.Context, gw types.NamespacedName, network string) (dataplane.Release, error)
}

// releaseView is a release as the API shows it.
type releaseView struct {
	Network string    `json:"network"`
	Time    time.Time `json:"time"`
	Expires time.Time `json:"expires"`
}

func viewOf(r dataplane.Release) releaseView {
	t := time.Unix(r.Before, 0).UTC()
	return releaseView{Network: r.Network.String(), Time: t, Expires: t.Add(releases.Keep)}
}

// releaseAttributes are what a release is authorised as: writing WAF
// policies in the Gateway's namespace. It lifts what that Gateway's
// policies set; a caller who may change them may as well switch the layer
// off there.
func releaseAttributes(ns, verb string) Attributes {
	return Attributes{Group: v1alpha1.GroupVersion.Group, Resource: wafPolicies.resource, Verb: verb, Namespace: ns}
}

// releasesOff answers when the installation does not send releases: its
// gateways' modules may refuse the item, and with it the whole
// configuration.
func (s *server) releasesOff(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Releases != nil && policy.BehaviorReleaseEnabled() {
		return false
	}
	problem(w, r, http.StatusServiceUnavailable, "this installation does not send behavior releases to its gateways (controlplane.behavior.release, --behavior-release)")
	return true
}

func (s *server) listReleases(w http.ResponseWriter, r *http.Request) {
	ns, name, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		return
	}
	// As reading the namespace's policies: what was lifted there is theirs.
	if s.authorize(w, r, releaseAttributes(ns, "list")) != 0 {
		return
	}
	if len(r.URL.Query()) != 0 {
		problem(w, r, http.StatusBadRequest, "no query parameters are accepted")
		return
	}
	if s.releasesOff(w, r) {
		return
	}
	if _, ok := s.servedGatewayObject(w, r, ns, name); !ok {
		return
	}
	rs, err := s.cfg.Releases.List(r.Context(), types.NamespacedName{Namespace: ns, Name: name})
	if err != nil {
		s.releaseStoreError(w, r, err)
		return
	}
	items := make([]releaseView, 0, len(rs))
	for _, x := range rs {
		items = append(items, viewOf(x))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// releaseOutcome is what a store's error means, for the answer and the
// audit alike: its status, whether nothing was written ("refused") or that
// cannot be told ("unknown"), and the detail for the caller.
func releaseOutcome(err error) (int, string, string) {
	switch {
	case errors.Is(err, releases.ErrFull):
		return http.StatusConflict, "refused", "the gateway holds as many releases as it can take (1024, or what fits in its configuration); each is kept 24 hours"
	case errors.Is(err, releases.ErrStoreFull):
		return http.StatusConflict, "refused", "the releases of all gateways together fill their ConfigMap; they are pruned as they expire, 24 hours after they were made"
	case errors.Is(err, releases.ErrUnreadable):
		return http.StatusConflict, "refused", "the gateway's stored releases cannot all be read; the Gateway's status says why"
	case apierrors.IsConflict(err):
		// The retries are spent: what another writer stored stands, and this
		// one was not written.
		return http.StatusConflict, "refused", "the releases were changed by another writer while this one was being stored; send it again"
	case errors.Is(err, releases.ErrMissing):
		return http.StatusServiceUnavailable, "refused", "the ConfigMap that holds releases does not exist; the installation makes it"
	}
	return http.StatusServiceUnavailable, "unknown", ""
}

// releaseStoreError answers for a store that refused or failed.
func (s *server) releaseStoreError(w http.ResponseWriter, r *http.Request, err error) {
	status, outcome, detail := releaseOutcome(err)
	if outcome == "unknown" || errors.Is(err, releases.ErrUnreadable) || errors.Is(err, releases.ErrMissing) {
		s.cfg.Log.Error(err, "releases", "request", requestID(r))
	}
	problem(w, r, status, detail)
}

const maxReleaseBody = 1 << 10

// release lifts a network's bans on one Gateway. Past authorisation every
// attempt is audited, whatever its outcome; the write limit comes first, so
// that the audit grows no faster than writes may be made.
func (s *server) release(w http.ResponseWriter, r *http.Request) {
	const resource = "gateways/behavior/releases"
	ns, name, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		s.auditRefused(r, opRelease, resource, ns, name, http.StatusForbidden)
		return
	}
	if status := s.authorize(w, r, releaseAttributes(ns, "create")); status != 0 {
		if status == http.StatusForbidden {
			s.auditRefused(r, opRelease, resource, ns, name, status)
		}
		return
	}
	if s.releasesOff(w, r) {
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	rec := map[string]any{"event": "behavior release", "request": requestID(r), "caller": userOf(r).Name, "uid": userOf(r).UID,
		"source": sourceOf(r), "namespace": ns, "gateway": name}
	refuse := func(status int, detail string) {
		rec["status"], rec["outcome"] = status, "refused"
		s.cfg.Audit.Record(rec)
		problem(w, r, status, detail)
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		refuse(http.StatusUnsupportedMediaType, "the body must be application/json")
		return
	}
	if len(r.URL.Query()) != 0 {
		refuse(http.StatusBadRequest, "no query parameters are accepted")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReleaseBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			refuse(http.StatusRequestEntityTooLarge, "")
			return
		}
		refuse(http.StatusBadRequest, "the body could not be read")
		return
	}
	// The network only: the time is the control plane's, never the caller's,
	// so that no release can be dated ahead to lift bans yet to come.
	// Strictly: repeated or case-variant keys, null and trailing data are
	// refused, as for policies.
	v, err := strictParse(data)
	top, _ := v.(map[string]any)
	given, isString := top["network"].(string)
	if err != nil || len(top) != 1 || !isString {
		refuse(http.StatusBadRequest, `the body is {"network": "..."} and nothing else`)
		return
	}
	// Recorded as given, bounded: the record says what was asked even when
	// it was refused.
	rec["network"] = clipped(given, 64)
	network, problemText := policy.ReleaseNetwork(given)
	if problemText != "" {
		rec["status"], rec["outcome"] = http.StatusUnprocessableEntity, "refused"
		s.cfg.Audit.Record(rec)
		invalid(w, r, []string{"network " + problemText})
		return
	}
	rec["network"] = network.String()
	served, err := s.servedGateway(r, ns, name)
	if err != nil {
		s.cfg.Log.Error(err, "reading", "request", requestID(r))
		refuse(http.StatusServiceUnavailable, "")
		return
	}
	if !served {
		refuse(http.StatusNotFound, "")
		return
	}
	// The write goes on when the caller goes away: its outcome must be known
	// to the audit record, whatever the caller does.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), forwardTimeout)
	defer cancel()
	added, err := s.cfg.Releases.Release(ctx, types.NamespacedName{Namespace: ns, Name: name}, network.String())
	if err != nil {
		rec["status"], rec["outcome"], _ = releaseOutcome(err)
		s.cfg.Audit.Record(rec)
		s.releaseStoreError(w, r, err)
		return
	}
	// Stored, not yet in effect: the module's release event says when a
	// proxy lifted something.
	rec["status"], rec["outcome"], rec["time"] = http.StatusCreated, "accepted", added.Before
	s.cfg.Audit.Record(rec)
	writeJSON(w, http.StatusCreated, viewOf(added))
}

// opRelease names a release in the records of refused writes.
const opRelease writeOp = "release"

// clipped bounds a caller's text for a record, on a character boundary.
func clipped(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xc0 == 0x80 {
		n--
	}
	return s[:n]
}
