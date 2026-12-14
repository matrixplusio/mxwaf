package mgmtapi

import (
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
)

// policyKind is one of the two policy resources and how to read it.
type policyKind struct {
	resource string
	// group is the API group authorised against; ours when empty.
	group string
	list  func(r *http.Request, rd client.Reader, ns string) ([]policyView, error)
	get   func(r *http.Request, rd client.Reader, ns, name string) (policyView, error)
}

// policyView is a policy as the API returns it: metadata reduced to what
// the contract lists, the spec field for field, and the conditions.
type policyView struct {
	Metadata objectMeta `json:"metadata"`
	Spec     any        `json:"spec"`
	Status   statusView `json:"status"`
}

type objectMeta struct {
	Namespace         string     `json:"namespace"`
	Name              string     `json:"name"`
	UID               string     `json:"uid,omitempty"`
	ResourceVersion   string     `json:"resourceVersion,omitempty"`
	CreationTimestamp *time.Time `json:"creationTimestamp,omitempty"`
}

type statusView struct {
	Conditions []conditionView `json:"conditions,omitempty"`
	// Targets are, for a policy with conditions per target or per Gateway
	// (BackendPolicy, BackendTLSPolicy), each one's.
	Targets []targetStatusView `json:"targets,omitempty"`
}

type targetStatusView struct {
	// Target is kind/name[:section] for a BackendPolicy's target, or the
	// Gateway as namespace/name for a BackendTLSPolicy.
	Target     string          `json:"target"`
	Conditions []conditionView `json:"conditions,omitempty"`
}

type conditionView struct {
	Type    string `json:"type"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message,omitempty"`
}

func view(m metav1.ObjectMeta, spec any, conds []metav1.Condition) policyView {
	v := policyView{Metadata: objectMeta{Namespace: m.Namespace, Name: m.Name, UID: string(m.UID), ResourceVersion: m.ResourceVersion}, Spec: spec}
	if !m.CreationTimestamp.IsZero() {
		t := m.CreationTimestamp.UTC()
		v.Metadata.CreationTimestamp = &t
	}
	for _, c := range conds {
		msg := c.Message
		if len(msg) > 1024 {
			msg = msg[:1024]
		}
		v.Status.Conditions = append(v.Status.Conditions, conditionView{Type: c.Type, Status: string(c.Status), Reason: c.Reason, Message: msg})
	}
	return v
}

var (
	wafPolicies = policyKind{
		resource: "wafpolicies",
		list: func(r *http.Request, rd client.Reader, ns string) ([]policyView, error) {
			var l v1alpha1.WAFPolicyList
			if err := rd.List(r.Context(), &l, client.InNamespace(ns)); err != nil {
				return nil, err
			}
			out := make([]policyView, len(l.Items))
			for i, p := range l.Items {
				out[i] = view(p.ObjectMeta, p.Spec, p.Status.Conditions)
			}
			return out, nil
		},
		get: func(r *http.Request, rd client.Reader, ns, name string) (policyView, error) {
			var p v1alpha1.WAFPolicy
			if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
				return policyView{}, err
			}
			return view(p.ObjectMeta, p.Spec, p.Status.Conditions), nil
		},
	}
	authPolicies = policyKind{
		resource: "authpolicies",
		list: func(r *http.Request, rd client.Reader, ns string) ([]policyView, error) {
			var l v1alpha1.AuthPolicyList
			if err := rd.List(r.Context(), &l, client.InNamespace(ns)); err != nil {
				return nil, err
			}
			out := make([]policyView, len(l.Items))
			for i, p := range l.Items {
				out[i] = view(p.ObjectMeta, p.Spec, p.Status.Conditions)
			}
			return out, nil
		},
		get: func(r *http.Request, rd client.Reader, ns, name string) (policyView, error) {
			var p v1alpha1.AuthPolicy
			if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
				return policyView{}, err
			}
			return view(p.ObjectMeta, p.Spec, p.Status.Conditions), nil
		},
	}
	accessPolicies = policyKind{
		resource: "accesspolicies",
		list: func(r *http.Request, rd client.Reader, ns string) ([]policyView, error) {
			var l v1alpha1.AccessPolicyList
			if err := rd.List(r.Context(), &l, client.InNamespace(ns)); err != nil {
				return nil, err
			}
			out := make([]policyView, len(l.Items))
			for i, p := range l.Items {
				out[i] = view(p.ObjectMeta, p.Spec, p.Status.Conditions)
			}
			return out, nil
		},
		get: func(r *http.Request, rd client.Reader, ns, name string) (policyView, error) {
			var p v1alpha1.AccessPolicy
			if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
				return policyView{}, err
			}
			return view(p.ObjectMeta, p.Spec, p.Status.Conditions), nil
		},
	}
)

const (
	defaultLimit = 100
	maxLimit     = 500
	maxPageBytes = 4 << 20
)

func (k policyKind) groupName() string {
	if k.group != "" {
		return k.group
	}
	return v1alpha1.GroupVersion.Group
}

func (s *server) listPolicies(kind policyKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ns, _, ok := pathNames(r)
		if !ok {
			// No such object can exist; answered as for a refusal, since
			// authorisation comes before the request's format.
			problem(w, r, http.StatusForbidden, "")
			return
		}
		if s.authorize(w, r, Attributes{Group: kind.groupName(), Resource: kind.resource, Verb: "list", Namespace: ns}) != 0 {
			return
		}
		q := r.URL.Query()
		for k := range q {
			if k != "limit" && k != "continue" {
				problem(w, r, http.StatusBadRequest, "unknown query parameter")
				return
			}
		}
		limit := defaultLimit
		if v := q["limit"]; len(v) > 0 {
			n, err := strconv.Atoi(v[0])
			if len(v) > 1 || err != nil || n < 1 || n > maxLimit {
				problem(w, r, http.StatusBadRequest, "limit is a number from 1 to 500")
				return
			}
			limit = n
		}
		// The token is bound to this query, so it cannot be replayed on
		// another namespace or kind.
		query := kind.resource + "\x00" + ns + "\x00" + strconv.Itoa(limit)
		after := ""
		if v := q["continue"]; len(v) > 0 {
			a, ok := s.pages.after(v[0], userOf(r), query)
			if len(v) > 1 || !ok {
				problem(w, r, http.StatusBadRequest, "the continue token is not valid here")
				return
			}
			after = a
		}
		items, err := kind.list(r, s.cfg.Reader, ns)
		if err != nil {
			s.cfg.Log.Error(err, "listing", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		slices.SortFunc(items, func(a, b policyView) int { return strings.Compare(a.Metadata.Name, b.Metadata.Name) })
		// The page starts after the last name shown.
		start := sort.Search(len(items), func(i int) bool { return after == "" || items[i].Metadata.Name > after })
		items = items[start:]
		// A page ends at the limit or once it holds maxPageBytes, whichever
		// comes first; it always holds at least one item.
		n, size := 0, 0
		for n < len(items) && n < limit {
			b, _ := json.Marshal(items[n])
			if n > 0 && size+len(b) > maxPageBytes {
				break
			}
			size += len(b)
			n++
		}
		// Never null: a nil page is what an empty configuration lists.
		body := map[string]any{"items": append([]policyView{}, items[:n]...)}
		if n < len(items) {
			body["continue"] = s.pages.token(userOf(r), query, items[n-1].Metadata.Name)
		}
		writeJSON(w, http.StatusOK, body)
	}
}

func (s *server) getPolicy(kind policyKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ns, name, ok := pathNames(r)
		if !ok {
			problem(w, r, http.StatusForbidden, "")
			return
		}
		// Authorised before looking: a caller without the permission learns
		// nothing about whether the policy exists.
		if s.authorize(w, r, Attributes{Group: kind.groupName(), Resource: kind.resource, Verb: "get", Namespace: ns, Name: name}) != 0 {
			return
		}
		v, err := kind.get(r, s.cfg.Reader, ns, name)
		if apierrors.IsNotFound(err) {
			problem(w, r, http.StatusNotFound, "")
			return
		}
		if err != nil {
			s.cfg.Log.Error(err, "reading", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		writeJSON(w, http.StatusOK, v)
	}
}

// rules returns the rule inventory of the Gateway's rule set. Every
// Gateway of this class runs the same rule files, so one inventory serves
// all; it is returned only when it describes those files.
func (s *server) rules(w http.ResponseWriter, r *http.Request) {
	ns, name, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusBadRequest, "the namespace or name is not a valid name")
		return
	}
	if s.authorize(w, r, Attributes{Group: "gateway.networking.k8s.io", Resource: "gateways", Verb: "get", Namespace: ns, Name: name}) != 0 {
		return
	}
	served, err := s.servedGateway(r, ns, name)
	if err != nil {
		s.cfg.Log.Error(err, "reading", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	if !served {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	if s.cfg.Inventory == nil {
		problem(w, r, http.StatusConflict, "no rule inventory describes the rules this Gateway runs")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.cfg.Inventory)
}

// servedGateway reports whether the Gateway exists and is of a class this
// control plane serves.
func (s *server) servedGateway(r *http.Request, ns, name string) (bool, error) {
	var gw gatewayv1.Gateway
	if err := s.cfg.Reader.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &gw); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	var gc gatewayv1.GatewayClass
	if err := s.cfg.Reader.Get(r.Context(), client.ObjectKey{Name: string(gw.Spec.GatewayClassName)}, &gc); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return string(gc.Spec.ControllerName) == controller.ControllerName, nil
}

// The read-only kinds: listed and read here, written with kubectl. Their
// specs hold no secrets (CA ConfigMaps and Services by name only), so they
// are given field for field, like the others.
var (
	backendPolicies = policyKind{
		resource: "backendpolicies",
		list: func(r *http.Request, rd client.Reader, ns string) ([]policyView, error) {
			var l v1alpha1.BackendPolicyList
			if err := rd.List(r.Context(), &l, client.InNamespace(ns)); err != nil {
				return nil, err
			}
			out := make([]policyView, len(l.Items))
			for i := range l.Items {
				out[i] = backendPolicyView(&l.Items[i])
			}
			return out, nil
		},
		get: func(r *http.Request, rd client.Reader, ns, name string) (policyView, error) {
			var p v1alpha1.BackendPolicy
			if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
				return policyView{}, err
			}
			return backendPolicyView(&p), nil
		},
	}
	gatewayPolicies = policyKind{
		resource: "gatewaypolicies",
		list: func(r *http.Request, rd client.Reader, ns string) ([]policyView, error) {
			var l v1alpha1.GatewayPolicyList
			if err := rd.List(r.Context(), &l, client.InNamespace(ns)); err != nil {
				return nil, err
			}
			out := make([]policyView, len(l.Items))
			for i, p := range l.Items {
				out[i] = view(p.ObjectMeta, p.Spec, p.Status.Conditions)
			}
			return out, nil
		},
		get: func(r *http.Request, rd client.Reader, ns, name string) (policyView, error) {
			var p v1alpha1.GatewayPolicy
			if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
				return policyView{}, err
			}
			return view(p.ObjectMeta, p.Spec, p.Status.Conditions), nil
		},
	}
	backendTLSPolicies = policyKind{
		resource: "backendtlspolicies", group: gatewayv1.GroupName,
		list: func(r *http.Request, rd client.Reader, ns string) ([]policyView, error) {
			var l gatewayv1.BackendTLSPolicyList
			if err := rd.List(r.Context(), &l, client.InNamespace(ns)); err != nil {
				return nil, err
			}
			out := make([]policyView, len(l.Items))
			for i := range l.Items {
				out[i] = backendTLSPolicyView(&l.Items[i])
			}
			return out, nil
		},
		get: func(r *http.Request, rd client.Reader, ns, name string) (policyView, error) {
			var p gatewayv1.BackendTLSPolicy
			if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
				return policyView{}, err
			}
			return backendTLSPolicyView(&p), nil
		},
	}
)

// readOnlyKinds pairs each read-only kind with its name in
// controller.OptionalKinds.
var readOnlyKinds = []struct {
	kind   string
	policy policyKind
}{{"BackendPolicy", backendPolicies}, {"GatewayPolicy", gatewayPolicies}, {"BackendTLSPolicy", backendTLSPolicies}}

// readOnlyPolicyKinds are those the cluster serves; none in file mode.
func (s *server) readOnlyPolicyKinds() []policyKind {
	var out []policyKind
	if s.cfg.File != nil {
		return out
	}
	for _, k := range readOnlyKinds {
		if s.cfg.Kinds[k.kind] {
			out = append(out, k.policy)
		}
	}
	return out
}

func (s *server) readOnlyPolicyResources() []string {
	out := []string{}
	for _, k := range s.readOnlyPolicyKinds() {
		out = append(out, k.resource)
	}
	return out
}

func backendPolicyView(p *v1alpha1.BackendPolicy) policyView {
	v := view(p.ObjectMeta, p.Spec, nil)
	for _, t := range p.Status.Targets {
		target := t.TargetRef.Kind + "/" + t.TargetRef.Name
		if t.TargetRef.SectionName != "" {
			target += ":" + t.TargetRef.SectionName
		}
		v.Status.Targets = append(v.Status.Targets, targetStatusView{Target: target, Conditions: view(metav1.ObjectMeta{}, nil, t.Conditions).Status.Conditions})
	}
	return v
}

// backendTLSPolicyView gives the status this control plane wrote, per
// Gateway; other implementations' entries are left out.
func backendTLSPolicyView(p *gatewayv1.BackendTLSPolicy) policyView {
	v := view(p.ObjectMeta, p.Spec, nil)
	for _, a := range p.Status.Ancestors {
		if string(a.ControllerName) != controller.ControllerName {
			continue
		}
		ns := p.Namespace
		if a.AncestorRef.Namespace != nil {
			ns = string(*a.AncestorRef.Namespace)
		}
		v.Status.Targets = append(v.Status.Targets, targetStatusView{Target: ns + "/" + string(a.AncestorRef.Name), Conditions: view(metav1.ObjectMeta{}, nil, a.Conditions).Status.Conditions})
	}
	return v
}
