package mgmtapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// writeKind is what writes need to know about a policy resource.
type writeKind struct {
	kind string
	// apiVersion and group are the resource's; empty means the policies'.
	apiVersion, group string
	specType          reflect.Type
	// check returns the control plane's own problems with a spec; an error
	// means the spec does not decode.
	check func(spec []byte) ([]string, error)
	// relax gives the two marks of relax.go for a write from before to
	// after: a nil before is a create, a nil after a delete. A spec that
	// does not read is marked both ways.
	relax func(before, after []byte) (relaxes, mayRelaxInherited bool)
	// actsBeyond reports whether a spec acts beyond the routes it targets:
	// the behaviour layer's bans and challenges hold for a source on every
	// route of the gateway. Nil for kinds that never do.
	actsBeyond func(spec []byte) bool
	// fromJSON reads an object as the API server returned it.
	fromJSON func(obj []byte) (policyView, error)
	// current reads the cached object: its version, uid and spec.
	current func(r *http.Request, rd client.Reader, ns, name string) (rv, uid string, spec []byte, err error)
	// editable, when set, says why a stored object may not be replaced
	// through the API ("" when it may): a replace writes the whole spec, so
	// what the API cannot express would be lost.
	editable func(spec []byte) string
	// removable, when set, says why a stored object may not be deleted
	// through the API ("" when it may), judged on the version the caller
	// read: what the API does not write it does not remove either.
	removable func(spec []byte) string
	// guard, when set, refuses a create or replace for what the object
	// would do among the others: status and reason, or 0. It reads the
	// cache; failing to read refuses.
	guard func(r *http.Request, g guardContext, ns, name string, spec []byte) (int, string)
	// gate, when set, refuses any write in a namespace for who the caller
	// is, beyond what authorisation said: status and reason, or 0.
	gate func(r *http.Request, g guardContext, ns string) (int, string)
	// deleteGuard, when set, refuses a delete for what the object is to the
	// others: status and reason, or 0. It reads the cache; failing to read
	// refuses.
	deleteGuard func(r *http.Request, g guardContext, ns, name string) (int, string)
	// relaxIn, when set, replaces relax for a kind whose marks depend on
	// the objects that refer to it, read from the cache.
	relaxIn func(r *http.Request, g guardContext, ns, name string, before, after []byte) (relaxes, mayRelaxInherited bool)
}

// guardContext is what a guard reads besides the request.
type guardContext struct {
	rd           client.Reader
	op           writeOp
	ownNamespace string
	slices       bool
	// groups: the cluster serves IP groups.
	groups bool
	srv    *server
}

// filled gives the groups listed with those the cache holds without their
// entries read whole (kube.GroupSlimmer), as the control plane builds with
// them.
func (g guardContext) filled(r *http.Request, items []v1alpha1.IPGroup) ([]v1alpha1.IPGroup, error) {
	if g.srv == nil {
		return items, nil
	}
	return g.srv.cfg.GroupSlim.Fill(r.Context(), g.srv.cfg.APIReader, items, nil)
}

func (s *server) guardContext(op writeOp) guardContext {
	return guardContext{rd: s.cfg.Reader, op: op, ownNamespace: s.cfg.OwnNamespace, slices: s.cfg.EndpointSlices, groups: s.cfg.Kinds["IPGroup"], srv: s}
}

// relaxOf gives the write's two marks, from relaxIn when the kind has it.
func (wk writeKind) relaxOf(r *http.Request, g guardContext, ns, name string, before, after []byte) (bool, bool) {
	if wk.relaxIn != nil {
		return wk.relaxIn(r, g, ns, name, before, after)
	}
	return wk.relax(before, after)
}

func (wk writeKind) groupName() string {
	if wk.group != "" {
		return wk.group
	}
	return v1alpha1.GroupVersion.Group
}

func (wk writeKind) version() string {
	if wk.apiVersion != "" {
		return wk.apiVersion
	}
	return v1alpha1.GroupVersion.String()
}

func decodeStrict(data []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(into)
}

var (
	wafWrites = writeKind{
		kind:     "WAFPolicy",
		specType: reflect.TypeFor[v1alpha1.WAFPolicySpec](),
		check: func(spec []byte) ([]string, error) {
			var s v1alpha1.WAFPolicySpec
			if err := decodeStrict(spec, &s); err != nil {
				return nil, err
			}
			p := kube.WAFPolicy(&v1alpha1.WAFPolicy{Spec: s})
			return append(p.Spec.Validate(), policy.BehaviorScopeProblems(p.Meta.Target.Scope, p.Spec)...), nil
		},
		relax: func(before, after []byte) (bool, bool) {
			var b, a v1alpha1.WAFPolicySpec
			if before != nil && json.Unmarshal(before, &b) != nil || after != nil && json.Unmarshal(after, &a) != nil {
				return true, true
			}
			bs := kube.WAFPolicy(&v1alpha1.WAFPolicy{Spec: b}).Spec
			as := kube.WAFPolicy(&v1alpha1.WAFPolicy{Spec: a}).Spec
			switch {
			case after == nil:
				// Even an empty policy may have been winning over a weaker one
				// on the same target, which now takes effect.
				return true, false
			case before == nil:
				return false, wafMayRelaxInherited(as)
			}
			// What it stops applying to falls back to the layers above.
			return b.TargetRef != a.TargetRef || wafRelaxes(bs, as), wafMayRelaxInherited(as)
		},
		actsBeyond: func(spec []byte) bool {
			var s v1alpha1.WAFPolicySpec
			// A spec that does not read is marked.
			if json.Unmarshal(spec, &s) != nil {
				return true
			}
			return kube.WAFPolicy(&v1alpha1.WAFPolicy{Spec: s}).Spec.Behavior.ActsOnSources()
		},
		fromJSON: func(obj []byte) (policyView, error) {
			var p v1alpha1.WAFPolicy
			if err := json.Unmarshal(obj, &p); err != nil {
				return policyView{}, err
			}
			return view(p.ObjectMeta, p.Spec, p.Status.Conditions), nil
		},
		current: func(r *http.Request, rd client.Reader, ns, name string) (string, string, []byte, error) {
			var p v1alpha1.WAFPolicy
			if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
				return "", "", nil, err
			}
			spec, err := json.Marshal(p.Spec)
			return p.ResourceVersion, string(p.UID), spec, err
		},
	}
	accessWrites = writeKind{
		kind:     "AccessPolicy",
		specType: reflect.TypeFor[v1alpha1.AccessPolicySpec](),
		check: func(spec []byte) ([]string, error) {
			var s v1alpha1.AccessPolicySpec
			if err := decodeStrict(spec, &s); err != nil {
				return nil, err
			}
			// Its references are judged by accessGuard, against the groups.
			return kube.AccessPolicy(&v1alpha1.AccessPolicy{Spec: s}, kube.IPGroups{Unchecked: true}).Spec.Validate(), nil
		},
		relax: accessRelax,
		// A change that takes fewer entries may bring in a policy the
		// namespace's budget left out (closed, 503): marked (review 4 L-4).
		relaxIn: func(r *http.Request, g guardContext, ns, name string, before, after []byte) (bool, bool) {
			relaxes, inherited := accessRelax(before, after)
			if !relaxes && before != nil && after != nil && budgetLeavesOut(r, g, ns) {
				relaxes = true
			}
			return relaxes, inherited
		},
		guard: accessGuard,
		fromJSON: func(obj []byte) (policyView, error) {
			var p v1alpha1.AccessPolicy
			if err := json.Unmarshal(obj, &p); err != nil {
				return policyView{}, err
			}
			return view(p.ObjectMeta, p.Spec, p.Status.Conditions), nil
		},
		current: func(r *http.Request, rd client.Reader, ns, name string) (string, string, []byte, error) {
			var p v1alpha1.AccessPolicy
			if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
				return "", "", nil, err
			}
			spec, err := json.Marshal(p.Spec)
			return p.ResourceVersion, string(p.UID), spec, err
		},
	}
)

const maxBody = 1 << 20

// writeOp is one of the three writes.
type writeOp string

const (
	opCreate  writeOp = "create"
	opReplace writeOp = "update"
	opDelete  writeOp = "delete"
)

// verbs are what each write is authorised as: what the API server will
// check for the request the control plane sends it. A replace is sent as a
// JSON patch, so it is a patch.
var verbs = map[writeOp]string{opCreate: "create", opReplace: "patch", opDelete: "delete"}

// write handles a create, replace or delete. Checks run in the contract's
// order: authorisation (authentication came before), then the request's
// format, then the control plane's own validation; only then is anything
// sent to the API server, which has the final word.
func (s *server) write(kind policyKind, wk writeKind, op writeOp) http.HandlerFunc {
	group := wk.groupName()
	return func(w http.ResponseWriter, r *http.Request) {
		ns, name, ok := pathNames(r)
		if !ok {
			problem(w, r, http.StatusForbidden, "")
			s.auditRefused(r, op, kind.resource, ns, name, http.StatusForbidden)
			return
		}
		attrs := Attributes{Group: group, Resource: kind.resource, Verb: verbs[op], Namespace: ns, Name: name}
		if status := s.authorize(w, r, attrs); status != 0 {
			if status == http.StatusForbidden {
				s.auditRefused(r, op, kind.resource, ns, name, status)
			}
			return
		}
		gc := s.guardContext(op)
		if wk.gate != nil {
			if status, why := wk.gate(r, gc, ns); status != 0 {
				s.auditRefused(r, op, kind.resource, ns, name, status)
				problem(w, r, status, why)
				return
			}
		}
		rec := auditRecord{op: op, resource: kind.resource, namespace: ns, name: name}
		fw, token, ok := s.forwarderFor(r)
		if !ok {
			problem(w, r, http.StatusForbidden, "accounts cannot write here: the control plane has no identity to write with")
			s.auditRefused(r, op, kind.resource, ns, name, http.StatusForbidden)
			return
		}
		// The write goes on when the caller goes away: its outcome must be
		// known to the audit record, whatever the caller does.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), forwardTimeout)
		defer cancel()

		if op == opDelete {
			q := r.URL.Query()
			rv, uid := q.Get("resourceVersion"), q.Get("uid")
			if len(q) != 2 || len(q["resourceVersion"]) != 1 || len(q["uid"]) != 1 || rv == "" || uid == "" || len(rv) > 64 || len(uid) > 64 {
				problem(w, r, http.StatusBadRequest, "resourceVersion and uid, as last read, are required and nothing else")
				return
			}
			if wk.removable != nil {
				// The API server's precondition holds the delete to this same
				// version and uid.
				crv, cuid, stored, err := wk.current(r, s.cfg.Reader, ns, name)
				switch {
				case apierrors.IsNotFound(err):
					problem(w, r, http.StatusNotFound, "")
					return
				case err != nil || crv != rv || cuid != uid:
					problem(w, r, http.StatusConflict, "the object was changed since it was read, or is not yet known here; read it again")
					return
				}
				if why := wk.removable(stored); why != "" {
					s.auditRefused(r, op, kind.resource, ns, name, http.StatusConflict)
					problem(w, r, http.StatusConflict, why)
					return
				}
			}
			if wk.deleteGuard != nil {
				if status, why := wk.deleteGuard(r, gc, ns, name); status != 0 {
					s.auditRefused(r, op, kind.resource, ns, name, status)
					problem(w, r, status, why)
					return
				}
			}
			if !s.writeAllowed(w, r) {
				return
			}
			defer func() { <-s.forwarding }()
			s.auditIntent(r, rec)
			rec.before, rec.beforeNote = s.before(r, wk, ns, name, rv)
			// Removing a policy falls back to the layers above; an unknown
			// "before" counts as relaxing.
			if rec.before == nil {
				rec.relaxes = true
			} else {
				rec.relaxes, _ = wk.relaxOf(r, gc, ns, name, rec.before, nil)
			}
			err := fw.Delete(ctx, token, kind.resource, ns, name, rv, uid)
			status, outcome := s.forwardStatus(r, err)
			if status == http.StatusOK {
				status = http.StatusNoContent
			}
			s.audit(r, rec, status, outcome)
			if status != http.StatusNoContent {
				forwardProblem(w, r, status)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}

		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			problem(w, r, http.StatusUnsupportedMediaType, "the body must be application/json")
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				problem(w, r, http.StatusRequestEntityTooLarge, "")
				return
			}
			problem(w, r, http.StatusBadRequest, "the body could not be read")
			return
		}
		if len(r.URL.Query()) != 0 {
			problem(w, r, http.StatusBadRequest, "no query parameters are accepted")
			return
		}
		b, err := parseBody(data, wk.specType, ns, name, op == opReplace)
		if err != nil {
			problem(w, r, http.StatusBadRequest, err.Error())
			return
		}
		// A create names the object in its body; the path has none.
		name = b.Name
		rec.name = name
		rec.note = b.Audit
		problems, err := wk.check(b.Spec)
		if err != nil {
			problem(w, r, http.StatusBadRequest, "the spec does not match the resource's schema")
			return
		}
		if len(problems) > 0 {
			s.auditRefused(r, op, kind.resource, ns, name, http.StatusUnprocessableEntity)
			invalid(w, r, problems)
			return
		}

		if op == opReplace && wk.editable != nil {
			// Judged on the version the caller read; the patch's test makes
			// the API server hold the write to that same version.
			rv, _, stored, err := wk.current(r, s.cfg.Reader, ns, name)
			switch {
			case apierrors.IsNotFound(err):
				problem(w, r, http.StatusNotFound, "")
				return
			case err != nil || rv != b.ResourceVersion:
				problem(w, r, http.StatusConflict, "the object was changed since it was read, or is not yet known here; read it again")
				return
			}
			if why := wk.editable(stored); why != "" {
				s.auditRefused(r, op, kind.resource, ns, name, http.StatusConflict)
				problem(w, r, http.StatusConflict, why)
				return
			}
		}
		if wk.guard != nil {
			if status, why := wk.guard(r, gc, ns, name, b.Spec); status != 0 {
				// Recorded, rate-limited: refusals say what others' routes hold.
				s.auditRefused(r, op, kind.resource, ns, name, status)
				problem(w, r, status, why)
				return
			}
		}
		if !s.writeAllowed(w, r) {
			return
		}
		defer func() { <-s.forwarding }()
		s.auditIntent(r, rec)
		// Recorded in the same form as "before", whatever escapes or
		// spacing the caller used; replaced below by what the API server
		// stored, once it has answered.
		rec.after = normalized(b.Spec, wk.specType)
		var out []byte
		if op == opCreate {
			obj, _ := json.Marshal(map[string]any{
				"apiVersion": wk.version(), "kind": wk.kind,
				"metadata": map[string]string{"namespace": ns, "name": name},
				"spec":     b.Spec,
			})
			rec.relaxes, rec.mayRelaxInherited = wk.relaxOf(r, gc, ns, name, nil, b.Spec)
			rec.affectsOtherRoutes = wk.actsBeyond != nil && wk.actsBeyond(b.Spec)
			out, err = fw.Create(ctx, token, kind.resource, ns, obj)
		} else {
			rec.before, rec.beforeNote = s.before(r, wk, ns, name, b.ResourceVersion)
			if rec.before == nil {
				// Unknown "before": counted as relaxing.
				_, rec.mayRelaxInherited = wk.relaxOf(r, gc, ns, name, nil, b.Spec)
				rec.relaxes = true
			} else {
				rec.relaxes, rec.mayRelaxInherited = wk.relaxOf(r, gc, ns, name, rec.before, b.Spec)
			}
			rec.affectsOtherRoutes = wk.actsBeyond != nil && wk.actsBeyond(b.Spec)
			// The spec only: labels, annotations, finalizers and owners on
			// the object stay as they are. The test makes a change since
			// the caller's read fail instead of being overwritten.
			patch, _ := json.Marshal([]map[string]any{
				{"op": "test", "path": "/metadata/resourceVersion", "value": b.ResourceVersion},
				{"op": "replace", "path": "/spec", "value": b.Spec},
			})
			out, err = fw.Patch(ctx, token, kind.resource, ns, name, patch)
		}
		status, outcome := s.forwardStatus(r, err)
		// The API server answers a failed test operation, a change made
		// since the caller's read, as an invalid request (seen on a
		// cluster). Told apart by reading the version as the caller.
		if op == opReplace && status == http.StatusUnprocessableEntity {
			if current, verr := fw.Version(ctx, token, kind.resource, ns, name); verr == nil && current != b.ResourceVersion {
				status = http.StatusConflict
			}
		}
		if status == http.StatusOK && op == opCreate {
			status = http.StatusCreated
		}
		var v policyView
		if status == http.StatusOK || status == http.StatusCreated {
			// What was stored, defaults and admission changes included.
			if v, err = wk.fromJSON(out); err == nil {
				if stored, merr := json.Marshal(v.Spec); merr == nil {
					rec.after = stored
				}
			}
		}
		s.audit(r, rec, status, outcome)
		if status != http.StatusOK && status != http.StatusCreated {
			forwardProblem(w, r, status)
			return
		}
		if err != nil {
			// Stored, but its answer could not be read: the caller is told
			// to look again rather than that it failed.
			s.cfg.Log.Error(err, "reading the API server's answer", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "the write was made; read the object again")
			return
		}
		writeJSON(w, status, v)
	}
}

const forwardTimeout = 15 * time.Second

// writeAllowed applies the per-caller write limit and a limit on all
// writes together, just before anything goes to the API server: what they
// protect is the API server's budget and the audit record. Requests
// refused earlier cost neither.
func (s *server) writeAllowed(w http.ResponseWriter, r *http.Request) bool {
	if s.writers.allow(userOf(r).key()) && s.allWrites.Allow() {
		select {
		case s.forwarding <- struct{}{}:
			return true
		default:
		}
	}
	w.Header().Set("Retry-After", "1")
	problem(w, r, http.StatusTooManyRequests, "")
	return false
}

// normalized is spec decoded as the resource's type and encoded again, or
// spec itself if that fails.
func normalized(spec []byte, t reflect.Type) []byte {
	v := reflect.New(t).Interface()
	if json.Unmarshal(spec, v) != nil {
		return spec
	}
	out, err := json.Marshal(v)
	if err != nil {
		return spec
	}
	return out
}

// before is the spec the caller's precondition names, when the cache holds
// that version, for the audit record.
func (s *server) before(r *http.Request, wk writeKind, ns, name, rv string) ([]byte, string) {
	rd := s.cfg.Reader
	// A group is read as stored: the cache may hold it without its entries
	// (kube.GroupSlimmer).
	if wk.kind == "IPGroup" && s.cfg.APIReader != nil {
		rd = s.cfg.APIReader
	}
	cachedRV, _, spec, err := wk.current(r, rd, ns, name)
	if err != nil || cachedRV != rv {
		return nil, "the version named by the precondition was not at hand"
	}
	return spec, ""
}

// forwardStatus maps the API server's answer to the API's, and says
// whether the write took effect: "applied", "refused", or "unknown" when
// no answer came (a timeout or a broken connection may come after the API
// server acted). Its messages are never passed on: admission policies may
// write anything into them.
func (s *server) forwardStatus(r *http.Request, err error) (int, string) {
	if err == nil {
		return http.StatusOK, "applied"
	}
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		s.cfg.Log.Error(err, "forwarding a write", "request", requestID(r))
		return http.StatusServiceUnavailable, "unknown"
	}
	switch {
	case apierrors.IsUnauthorized(err):
		return http.StatusUnauthorized, "refused"
	case apierrors.IsForbidden(err):
		return http.StatusForbidden, "refused"
	case apierrors.IsNotFound(err):
		return http.StatusNotFound, "refused"
	case apierrors.IsConflict(err), apierrors.IsAlreadyExists(err):
		return http.StatusConflict, "refused"
	case apierrors.IsInvalid(err), apierrors.IsBadRequest(err):
		return http.StatusUnprocessableEntity, "refused"
	case apierrors.IsTooManyRequests(err):
		return http.StatusTooManyRequests, "refused"
	case apierrors.IsTimeout(err), apierrors.IsServerTimeout(err):
		return http.StatusServiceUnavailable, "unknown"
	}
	// Any other answer, a 500 among them, may come after the API server
	// stored the object.
	s.cfg.Log.Error(err, "forwarding a write", "request", requestID(r))
	return http.StatusServiceUnavailable, "unknown"
}

// forwardProblem answers with what the API server said, in the API's words
// and with the headers the contract gives each status.
func forwardProblem(w http.ResponseWriter, r *http.Request, status int) {
	detail := ""
	switch status {
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", "Bearer")
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", "1")
	case http.StatusConflict:
		detail = "the object was changed, created or deleted since it was read"
	case http.StatusUnprocessableEntity:
		detail = "the API server or the cluster's admission policies refused the object"
	}
	problem(w, r, status, detail)
}

// invalid answers 422 with the control plane's own findings.
func invalid(w http.ResponseWriter, r *http.Request, problems []string) {
	if len(problems) > 50 {
		problems = problems[:50]
	}
	for i, p := range problems {
		if len(p) > 1024 {
			problems[i] = p[:1024]
		}
	}
	body := map[string]any{"type": "about:blank", "title": http.StatusText(http.StatusUnprocessableEntity), "status": http.StatusUnprocessableEntity,
		"instance": requestID(r), "problems": problems}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusUnprocessableEntity)
	_ = json.NewEncoder(w).Encode(body)
}

type auditRecord struct {
	op                  writeOp
	resource, namespace string
	name                string
	before, after       []byte
	beforeNote          string
	relaxes             bool
	mayRelaxInherited   bool
	// affectsOtherRoutes: the spec written bans or challenges sources, which
	// holds on every route of the gateway, not only those it targets.
	affectsOtherRoutes bool
	note               auditNote
}

// audit writes one record per write that reached the forwarding step:
// who, from where, what, the outcome and the spec before and after. It
// never holds the token.
func (s *server) audit(r *http.Request, rec auditRecord, status int, outcome string) {
	u := userOf(r)
	f := map[string]any{"event": "write", "request": requestID(r), "caller": u.Name, "uid": u.UID, "source": sourceOf(r),
		"operation": string(rec.op), "resource": rec.resource, "namespace": rec.namespace, "name": rec.name,
		"status": status, "outcome": outcome, "relaxes": rec.relaxes, "mayRelaxInherited": rec.mayRelaxInherited,
		"affectsOtherRoutes": rec.affectsOtherRoutes}
	if rec.before != nil {
		auditSpec(f, "before", rec.before)
	} else if rec.beforeNote != "" {
		f["beforeNote"] = rec.beforeNote
	}
	if rec.after != nil {
		auditSpec(f, "after", rec.after)
	}
	// Where the spec changed, for the audit page to say what a write did
	// without reading the two specs side by side (walk 2026-12-21).
	if rec.before != nil && rec.after != nil {
		if c := filemode.Changes(rec.before, rec.after); len(c) > 0 {
			f["changes"] = c
		}
	}
	// Named as the caller's: nothing checks them.
	if rec.note.Reason != "" {
		f["callerReason"] = rec.note.Reason
	}
	if rec.note.Event != "" {
		f["callerEvent"] = rec.note.Event
	}
	s.cfg.Audit.Record(f)
}

// auditRefused records writes refused before they were sent (401, 403, and
// the API's own 409 and 422), at most a few a second per source, so that a flood of them cannot flood
// the record.
func (s *server) auditRefused(r *http.Request, op writeOp, resource, ns, name string, status int) {
	if s.cfg.Audit == nil || !s.refusedLog.allow(sourceOf(r)) {
		return
	}
	u := userOf(r)
	s.cfg.Audit.Record(map[string]any{"event": "write refused", "request": requestID(r), "caller": u.Name, "uid": u.UID,
		"source": sourceOf(r), "operation": string(op), "resource": resource, "namespace": ns, "name": name, "status": status})
}

// auditIntent records a write about to be forwarded, so that a process
// stopped part way leaves a trace of it; the outcome follows under the
// same request id.
func (s *server) auditIntent(r *http.Request, rec auditRecord) {
	u := userOf(r)
	s.cfg.Audit.Record(map[string]any{"event": "write intent", "request": requestID(r), "caller": u.Name, "uid": u.UID,
		"source": sourceOf(r), "operation": string(rec.op), "resource": rec.resource, "namespace": rec.namespace, "name": rec.name})
}

// accessRelax marks an access policy write by its own spec.
func accessRelax(before, after []byte) (bool, bool) {
	var b, a v1alpha1.AccessPolicySpec
	if before != nil && json.Unmarshal(before, &b) != nil || after != nil && json.Unmarshal(after, &a) != nil {
		return true, true
	}
	// Canonical lists, so that a deny entry written another way
	// is the same entry.
	bs := kube.AccessPolicy(&v1alpha1.AccessPolicy{Spec: b}, kube.IPGroups{Unchecked: true}).Spec.WithDefaults()
	as := kube.AccessPolicy(&v1alpha1.AccessPolicy{Spec: a}, kube.IPGroups{Unchecked: true}).Spec.WithDefaults()
	switch {
	case after == nil:
		// As for WAF policies: a weaker one may now take its place.
		return true, false
	case before == nil:
		return false, accessMayRelaxInherited(as)
	}
	return b.TargetRef != a.TargetRef || accessRelaxes(bs, as) || groupsRelax(b, a), accessMayRelaxInherited(as)
}
