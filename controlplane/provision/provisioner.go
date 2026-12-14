package provision

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
)

// DefaultMaxGateways is how many Gateways get proxies by default.
const DefaultMaxGateways = 32

// DefaultMaxGatewaysPerNamespace bounds one namespace's share: without it
// the first namespace to create 32 Gateways would leave every other tenant
// none. 4 leaves a namespace room for a few (public, internal, staging) while
// eight namespaces at their share still fit in the default total.
const DefaultMaxGatewaysPerNamespace = 4

// DefinitionForAnnotation, on a definition ConfigMap, names the Gateways
// ("namespace/name", comma separated) whose pods mount it.
const DefinitionForAnnotation = "mxwaf.matrixplus.io/openapi-for"

// orphanedSecrets counts client certificate Secrets left behind: cert-manager
// keeps a Certificate's Secret when the Certificate is deleted, and the control
// plane may not delete Secrets.
var orphanedSecrets = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "mxwaf_controlplane_orphaned_secrets",
	Help: "Client certificate Secrets of removed gateway proxies that were left in the control plane's namespace, to be deleted by an operator (label app.kubernetes.io/managed-by=mxwaf-controlplane).",
})

// forbiddenDefinitions counts reads of a listed definition ConfigMap the
// control plane was refused: the chart's Role names them, so a refusal is a
// mistake in the permissions, and the definition is not mounted.
var forbiddenDefinitions = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "mxwaf_controlplane_definition_forbidden_total",
	Help: "Reads of a listed interface definition ConfigMap that the API server refused; such a ConfigMap is not mounted. By ConfigMap.",
}, []string{"configmap"})

func init() { metrics.Registry.MustRegister(orphanedSecrets, forbiddenDefinitions) }

// Provisioner makes and removes the Gateways' proxies.
type Provisioner struct {
	Config
	// MaxGateways is how many Gateways get proxies, first come first served.
	MaxGateways int
	// MaxPerNamespace is how many of them one namespace may have; past it
	// a namespace's newest Gateways get none, and take no place.
	MaxPerNamespace int
	// Client reads from the cache and writes.
	Client client.Client
	// Reader reads the definition ConfigMaps, which are not cached.
	Reader client.Reader
	Log    logr.Logger
}

// Candidate is a Gateway of the class, as admission sees it.
type Candidate struct {
	Namespace, Name string
	Created         time.Time
	// Since, when set, is when it was first admitted, as its status says: it
	// holds a place, ahead of every Gateway that holds none (review H-1).
	Since time.Time
	// Addresses are those it asks for by value.
	Addresses []netip.Addr
	// Problem, when set, keeps the Gateway from having proxies at all,
	// whatever the quota.
	Problem string
	// Frozen: its proxies are neither made nor removed here, its class
	// being claimed by another control plane too (Conflict) or its class's
	// parameters unusable.
	Frozen, Conflict bool
}

// Ref is the candidate as namespace/name.
func (c Candidate) Ref() string { return c.Namespace + "/" + c.Name }

// Admission is who gets proxies.
type Admission struct {
	// Rank is each eligible Gateway's place, from 0; admitted below Max.
	Rank map[string]int
	Max  int
	// Names are the object names taken, by the Gateway that holds each:
	// two Gateways whose names come out alike are told apart by this.
	Names map[string]string
	// OverNamespace are Gateways past their namespace's share.
	OverNamespace map[string]bool
	PerNamespace  int
	// Known are every candidate; Frozen those whose proxies stay as they are.
	Known, Frozen map[string]bool
	// Conflict: some class of ours is claimed by another control plane too,
	// whether or not a Gateway of it is left. Of a Gateway gone, the class
	// it was of cannot be told from what another control plane made.
	Conflict bool
	// FrozenClasses are classes whose parameters are unusable: the objects
	// of their Gateways, gone or not, stay.
	FrozenClasses map[string]bool
	// AddressHolders are, by address asked for, the Gateway that has it:
	// the oldest one admitted that asks.
	AddressHolders map[netip.Addr]string
}

// Admitted says whether the Gateway gets proxies.
func (a *Admission) Admitted(ref string) bool {
	r, ok := a.Rank[ref]
	return ok && r < a.Max
}

// Admit ranks the candidates: those holding a place first, by when they
// were first admitted, then the others; ties by creation, then
// namespace/name.
// A Gateway that leaves (another class, addresses it cannot have, deleted)
// loses its place and comes back at the end: a Gateway served is never
// pushed out by one that came later, whenever it was made, and the order is
// the same on every replica and every pass.
func (p *Provisioner) Admit(cands []Candidate) *Admission {
	return Admit(cands, p.MaxGateways, p.MaxPerNamespace, p.Defaults.NamePrefix)
}

// Admit ranks candidates as Provisioner.Admit does, at most maxGateways of
// them and perNS of one namespace (DefaultMaxGatewaysPerNamespace when not
// above 0). The control plane builds the configuration of the same
// Gateways it gives proxies to, and no other: one past the quota costs
// nothing to keep.
func Admit(cands []Candidate, maxGateways, perNS int, namePrefix string) *Admission {
	eligible := slices.DeleteFunc(slices.Clone(cands), func(c Candidate) bool { return c.Problem != "" })
	slices.SortFunc(eligible, func(a, b Candidate) int {
		if ah, bh := !a.Since.IsZero(), !b.Since.IsZero(); ah != bh {
			if ah {
				return -1
			}
			return 1
		}
		// Admitted in the same second (the status keeps seconds; an upgrade
		// admits every Gateway at once): the older first (quota review 2 L-B).
		if c := a.Since.Compare(b.Since); c != 0 {
			return c
		}
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.Ref(), b.Ref())
	})
	if perNS <= 0 {
		perNS = DefaultMaxGatewaysPerNamespace
	}
	adm := &Admission{Rank: map[string]int{}, Max: maxGateways, Names: map[string]string{}, OverNamespace: map[string]bool{},
		PerNamespace: perNS, Known: map[string]bool{}, Frozen: map[string]bool{}, FrozenClasses: map[string]bool{}, AddressHolders: map[netip.Addr]string{}}
	for _, c := range cands {
		adm.Known[c.Ref()] = true
		if c.Frozen || c.Conflict {
			adm.Frozen[c.Ref()] = true
		}
		if c.Conflict {
			adm.Conflict = true
		}
	}
	// Frozen Gateways keep their places on purpose: their proxies are left
	// running, not removed, so giving the places away would let more proxies
	// run than the quota allows.
	inNS := map[string]int{}
	i := 0
	for _, c := range eligible {
		if _, dup := adm.Rank[c.Ref()]; dup || adm.OverNamespace[c.Ref()] {
			continue
		}
		// Past its namespace's share a Gateway takes no place in the total,
		// so one namespace cannot crowd the others out.
		if inNS[c.Namespace] >= perNS {
			adm.OverNamespace[c.Ref()] = true
			continue
		}
		inNS[c.Namespace]++
		adm.Rank[c.Ref()] = i
		i++
		if adm.Rank[c.Ref()] < maxGateways {
			name := ObjectName(namePrefix, c.Namespace, c.Name)
			if _, taken := adm.Names[name]; !taken {
				adm.Names[name] = c.Ref()
			}
			for _, a := range c.Addresses {
				if _, taken := adm.AddressHolders[a]; !taken {
					adm.AddressHolders[a] = c.Ref()
				}
			}
		}
	}
	return adm
}

// Eligibility says why a Gateway cannot have proxies, or "". key is the
// gateway its proxies claim, which the control plane reads back to check
// their certificate: a key shortened to fit cannot be.
func Eligibility(gw *gatewayv1.Gateway, key string) string {
	ns, name, ok := gatewayid.Parse(key)
	if _, problem := RequestedAddresses(gw); problem != "" {
		return problem
	}
	switch {
	case key == "":
		return "the namespace or name is not a valid name"
	case !ok || ns != gw.Namespace || name != gw.Name:
		return fmt.Sprintf("namespace.name is longer than the %d characters a proxy can claim", gatewayid.MaxKey)
	}
	return ""
}

// Result is what became of one Gateway's proxies.
type Result struct {
	// Problem, when set, says why the Gateway has no proxies, with its
	// Gateway API reason.
	Problem, Reason string
	// ReadyReplicas of its Deployment.
	ReadyReplicas int32
	// Addresses of its Service: of those it asked for, when it asked.
	Addresses []gatewayv1.GatewayStatusAddress
	// Unassigned, when set, says which addresses asked for the load
	// balancer has not given yet.
	Unassigned string
}

// ErrCollision is an object of the Gateway's name that belongs to another.
var ErrCollision = errors.New("an object of this name belongs to another Gateway")

// Ensure makes the Gateway's objects what they should be, and says how they
// stand. Only the leader calls it.
func (p *Provisioner) Ensure(ctx context.Context, g Gateway, adm *Admission) (Result, error) {
	ref := g.Ref()
	name := ObjectName(p.Defaults.NamePrefix, g.Namespace, g.Name)
	if holder := adm.Names[name]; holder != ref {
		return Result{Problem: "the proxies' object name " + name + " is taken by another Gateway's", Reason: string(gatewayv1.GatewayReasonInvalid)}, nil
	}
	objs, err := p.Build(g)
	if err != nil {
		return Result{}, err
	}
	// The certificate first: the pods mount its Secret.
	for _, o := range []client.Object{objs.Certificate, objs.Deployment} {
		if err := p.apply(ctx, ref, o); err != nil {
			return p.failed(name, err)
		}
	}
	if objs.Service != nil {
		err = p.apply(ctx, ref, objs.Service)
	} else {
		err = p.remove(ctx, ref, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: p.Namespace, Name: name}})
	}
	if err != nil {
		return p.failed(name, err)
	}
	if objs.PDB != nil {
		err = p.apply(ctx, ref, objs.PDB)
	} else {
		err = p.remove(ctx, ref, &policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Namespace: p.Namespace, Name: name}})
	}
	if err != nil {
		return p.failed(name, err)
	}
	if objs.NetworkPolicy != nil {
		err = p.apply(ctx, ref, objs.NetworkPolicy)
	} else {
		err = p.remove(ctx, ref, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: p.Namespace, Name: name}})
	}
	if err != nil {
		return p.failed(name, err)
	}
	// After the Deployment: turned off, the Deployment has its count back
	// before the autoscaler goes.
	if objs.HPA != nil {
		err = p.apply(ctx, ref, objs.HPA)
	} else {
		err = p.remove(ctx, ref, &autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: metav1.ObjectMeta{Namespace: p.Namespace, Name: name}})
	}
	if err != nil {
		return p.failed(name, err)
	}
	res, err := p.Observe(ctx, ref, name)
	if err == nil && len(g.Addresses) > 0 {
		var missing []string
		if res.Addresses, missing = assigned(res.Addresses, g.Addresses); len(missing) > 0 {
			res.Unassigned = "the load balancer has not given the address(es) asked for yet: " + strings.Join(missing, ", ")
		}
	}
	return res, err
}

func (p *Provisioner) failed(name string, err error) (Result, error) {
	if errors.Is(err, ErrCollision) {
		return Result{Problem: "the proxies' object name " + name + " is taken by another Gateway's", Reason: string(gatewayv1.GatewayReasonInvalid)}, nil
	}
	return Result{}, err
}

// Observe reads how the Gateway's proxies stand.
func (p *Provisioner) Observe(ctx context.Context, ref, name string) (Result, error) {
	var res Result
	var dep appsv1.Deployment
	switch err := p.Client.Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: name}, &dep); {
	case apierrors.IsNotFound(err):
	case err != nil:
		return res, err
	case dep.Annotations[AnnotationGatewayRef] == ref:
		res.ReadyReplicas = dep.Status.ReadyReplicas
	}
	var svc corev1.Service
	switch err := p.Client.Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: name}, &svc); {
	case apierrors.IsNotFound(err):
	case err != nil:
		return res, err
	case svc.Annotations[AnnotationGatewayRef] == ref:
		res.Addresses = Addresses(&svc)
	}
	return res, nil
}

// maxAddresses is what Gateway status takes.
const maxAddresses = 16

// Addresses are a Service's, as a Gateway's status gives them: a load
// balancer's once it has one, the cluster address otherwise; none while a
// load balancer is pending.
func Addresses(svc *corev1.Service) []gatewayv1.GatewayStatusAddress {
	ip, host := gatewayv1.IPAddressType, gatewayv1.HostnameAddressType
	var out []gatewayv1.GatewayStatusAddress
	add := func(t *gatewayv1.AddressType, v string) {
		if v == "" || len(v) > 253 || len(out) >= maxAddresses {
			return
		}
		a := gatewayv1.GatewayStatusAddress{Type: t, Value: v}
		if !slices.ContainsFunc(out, func(b gatewayv1.GatewayStatusAddress) bool { return equality.Semantic.DeepEqual(a, b) }) {
			out = append(out, a)
		}
	}
	if svc.Spec.Type == corev1.ServiceTypeLoadBalancer {
		for _, in := range svc.Status.LoadBalancer.Ingress {
			add(&ip, in.IP)
			add(&host, in.Hostname)
		}
		return out
	}
	ips := svc.Spec.ClusterIPs
	if len(ips) == 0 {
		ips = []string{svc.Spec.ClusterIP}
	}
	for _, v := range ips {
		if v != corev1.ClusterIPNone {
			add(&ip, v)
		}
	}
	return out
}

// apply creates the object, or updates it when what it should be has
// changed. One made for another Gateway is not touched.
func (p *Provisioner) apply(ctx context.Context, ref string, want client.Object) error {
	hash, err := SpecHash(want.GetLabels(), want.GetAnnotations(), specOf(want))
	if err != nil {
		return err
	}
	annotations := maps.Clone(want.GetAnnotations())
	annotations[AnnotationSpecHash] = hash
	want.SetAnnotations(annotations)

	have := want.DeepCopyObject().(client.Object)
	switch err := p.Client.Get(ctx, client.ObjectKeyFromObject(want), have); {
	case apierrors.IsNotFound(err):
		p.Log.Info("creating a gateway proxy object", "gateway", ref, "kind", kindOf(want), "name", want.GetName())
		err := p.Client.Create(ctx, want)
		// There, but not in the cache: ours, just made and not yet seen, or
		// someone else's, which the cache does not hold and which is not
		// touched.
		if apierrors.IsAlreadyExists(err) {
			got := want.DeepCopyObject().(client.Object)
			if rerr := p.Reader.Get(ctx, client.ObjectKeyFromObject(want), got); rerr != nil {
				return rerr
			}
			if got.GetLabels()[LabelManagedBy] == ManagedBy && got.GetAnnotations()[AnnotationGatewayRef] == ref {
				return nil
			}
			return fmt.Errorf("%w: %s %s", ErrCollision, kindOf(want), want.GetName())
		}
		return err
	case err != nil:
		return err
	}
	if have.GetLabels()[LabelManagedBy] != ManagedBy || have.GetAnnotations()[AnnotationGatewayRef] != ref {
		return fmt.Errorf("%w: %s %s", ErrCollision, kindOf(want), want.GetName())
	}
	if have.GetAnnotations()[AnnotationSpecHash] == hash {
		return nil
	}
	// Labels and annotations of others are kept; ours are set.
	l := have.GetLabels()
	maps.Copy(l, want.GetLabels())
	have.SetLabels(l)
	a := have.GetAnnotations()
	// The address annotation written before, when no longer written: the
	// load balancer would go on asking for an address given up.
	if old := a[AnnotationAddressKey]; old != "" {
		if _, still := annotations[old]; !still {
			delete(a, old)
		}
	}
	delete(a, AnnotationAddressKey)
	maps.Copy(a, annotations)
	have.SetAnnotations(a)
	setSpec(have, want)
	p.Log.Info("updating a gateway proxy object", "gateway", ref, "kind", kindOf(want), "name", want.GetName())
	return p.Client.Update(ctx, have)
}

func specOf(o client.Object) any {
	switch o := o.(type) {
	case *Certificate:
		return o.Spec
	case *appsv1.Deployment:
		return o.Spec
	case *corev1.Service:
		return o.Spec
	case *policyv1.PodDisruptionBudget:
		return o.Spec
	case *networkingv1.NetworkPolicy:
		return o.Spec
	case *autoscalingv2.HorizontalPodAutoscaler:
		return o.Spec
	}
	panic(fmt.Sprintf("provision: no spec for %T", o))
}

// setSpec puts want's spec into have. Of a Service, what the API server
// allocated stays: its addresses, and the node ports of ports kept. Of a
// Deployment without a count (autoscaled), the count the autoscaler set
// stays: left out, the API server would make it 1.
func setSpec(have, want client.Object) {
	switch h := have.(type) {
	case *Certificate:
		h.Spec = want.(*Certificate).Spec
	case *appsv1.Deployment:
		replicas := h.Spec.Replicas
		h.Spec = want.(*appsv1.Deployment).Spec
		if h.Spec.Replicas == nil {
			h.Spec.Replicas = replicas
		}
	case *autoscalingv2.HorizontalPodAutoscaler:
		h.Spec = want.(*autoscalingv2.HorizontalPodAutoscaler).Spec
	case *policyv1.PodDisruptionBudget:
		h.Spec = want.(*policyv1.PodDisruptionBudget).Spec
	case *networkingv1.NetworkPolicy:
		h.Spec = want.(*networkingv1.NetworkPolicy).Spec
	case *corev1.Service:
		w := want.(*corev1.Service)
		nodePorts := map[int32]int32{}
		for _, port := range h.Spec.Ports {
			nodePorts[port.Port] = port.NodePort
		}
		ports := slices.Clone(w.Spec.Ports)
		if w.Spec.Type != corev1.ServiceTypeClusterIP && h.Spec.Type != corev1.ServiceTypeClusterIP {
			for i := range ports {
				ports[i].NodePort = nodePorts[ports[i].Port]
			}
		}
		h.Spec.Type, h.Spec.Selector, h.Spec.Ports, h.Spec.LoadBalancerIP = w.Spec.Type, w.Spec.Selector, ports, w.Spec.LoadBalancerIP
		h.Spec.SessionAffinity, h.Spec.SessionAffinityConfig = w.Spec.SessionAffinity, w.Spec.SessionAffinityConfig
		// Ours for a load balancer; on other types the API server's
		// (NodePort) or none allowed (ClusterIP).
		if w.Spec.Type == corev1.ServiceTypeLoadBalancer || h.Spec.ExternalTrafficPolicy == corev1.ServiceExternalTrafficPolicyLocal {
			h.Spec.ExternalTrafficPolicy = w.Spec.ExternalTrafficPolicy
		}
	}
}

func kindOf(o client.Object) string {
	switch o.(type) {
	case *Certificate:
		return "Certificate"
	case *appsv1.Deployment:
		return "Deployment"
	case *corev1.Service:
		return "Service"
	case *policyv1.PodDisruptionBudget:
		return "PodDisruptionBudget"
	case *networkingv1.NetworkPolicy:
		return "NetworkPolicy"
	case *autoscalingv2.HorizontalPodAutoscaler:
		return "HorizontalPodAutoscaler"
	}
	return fmt.Sprintf("%T", o)
}

// remove deletes an object of the Gateway's that should not be there.
func (p *Provisioner) remove(ctx context.Context, ref string, o client.Object) error {
	switch err := p.Client.Get(ctx, client.ObjectKeyFromObject(o), o); {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return err
	}
	if o.GetLabels()[LabelManagedBy] != ManagedBy || o.GetAnnotations()[AnnotationGatewayRef] != ref {
		return nil
	}
	return p.delete(ctx, o)
}

func (p *Provisioner) delete(ctx context.Context, o client.Object) error {
	p.Log.Info("deleting a gateway proxy object", "gateway", o.GetAnnotations()[AnnotationGatewayRef], "kind", kindOf(o), "name", o.GetName())
	err := p.Client.Delete(ctx, o, client.PropagationPolicy(metav1.DeletePropagationBackground))
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if c, ok := o.(*Certificate); ok {
		p.orphaned(ctx, c)
	}
	return nil
}

// orphaned says that a deleted Certificate's Secret stays. The control plane
// may read TLS Secrets (for listeners) but delete none, so it only tells.
func (p *Provisioner) orphaned(ctx context.Context, c *Certificate) {
	var s corev1.Secret
	err := p.Client.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: c.Spec.SecretName}, &s)
	if apierrors.IsNotFound(err) {
		return
	}
	orphanedSecrets.Inc()
	p.Log.Info("WARNING: a removed gateway proxy's client certificate Secret is left behind; delete it", "namespace", c.Namespace, "secret", c.Spec.SecretName)
}

// Collect deletes every object this installation made that no admitted
// Gateway holds: the Gateway is gone, is of another class, has lost its place,
// or the object is under a name it no longer has. Only the leader calls it.
func (p *Provisioner) Collect(ctx context.Context, adm *Admission) error {
	sel := client.MatchingLabels(p.ManagedSelector())
	in := client.InNamespace(p.Namespace)
	var errs []error
	keep := func(o client.Object) bool {
		ref := o.GetAnnotations()[AnnotationGatewayRef]
		switch {
		case adm.Frozen[ref]:
			// Another control plane claims the class: not ours alone to remove.
			return true
		case adm.Conflict && !adm.Known[ref]:
			// Its Gateway is gone, and of which class cannot be told: it may
			// have been of the class in conflict.
			p.Log.Info("a gateway proxy object is kept while another control plane claims a GatewayClass of ours", "gateway", ref, "kind", kindOf(o), "name", o.GetName())
			return true
		case !adm.Known[ref] && adm.FrozenClasses[o.GetAnnotations()[AnnotationGatewayClass]]:
			// Of a class whose parameters are unusable: nothing of it moves.
			return true
		case !adm.Known[ref] && len(adm.FrozenClasses) > 0 && o.GetAnnotations()[AnnotationGatewayClass] == "":
			// Made before objects named their class: it may have been of a
			// frozen one. Such objects get the annotation at their Gateway's
			// next reconcile; only those of Gateways gone meanwhile wait.
			p.Log.Info("a gateway proxy object of unknown class is kept while a GatewayClass's parameters are unusable", "gateway", ref, "kind", kindOf(o), "name", o.GetName())
			return true
		}
		return ref != "" && adm.Names[o.GetName()] == ref && adm.Admitted(ref)
	}
	var deps appsv1.DeploymentList
	var svcs corev1.ServiceList
	var pdbs policyv1.PodDisruptionBudgetList
	var certs CertificateList
	var nps networkingv1.NetworkPolicyList
	var hpas autoscalingv2.HorizontalPodAutoscalerList
	for _, list := range []client.ObjectList{&deps, &svcs, &pdbs, &certs, &nps, &hpas} {
		if err := p.Client.List(ctx, list, in, sel); err != nil {
			errs = append(errs, err)
		}
	}
	var stale []client.Object
	for i := range deps.Items {
		stale = append(stale, &deps.Items[i])
	}
	for i := range svcs.Items {
		stale = append(stale, &svcs.Items[i])
	}
	for i := range pdbs.Items {
		stale = append(stale, &pdbs.Items[i])
	}
	for i := range certs.Items {
		stale = append(stale, &certs.Items[i])
	}
	for i := range nps.Items {
		stale = append(stale, &nps.Items[i])
	}
	for i := range hpas.Items {
		stale = append(stale, &hpas.Items[i])
	}
	for _, o := range stale {
		// Listed by label from this namespace only; checked again, as a
		// cache may be wider than asked.
		if o.GetNamespace() != p.Namespace || o.GetLabels()[LabelManagedBy] != ManagedBy || keep(o) {
			continue
		}
		if err := p.delete(ctx, o); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Definitions are the definition ConfigMaps whose annotation names the
// Gateway, of those the defaults let be mounted. A missing one is left out;
// one the control plane may not read is left out too, logged, counted, and
// in forbidden for the Gateway's status. Any other failure is returned, so
// that the pods are not rolled on a guess.
func (p *Provisioner) Definitions(ctx context.Context, namespace, name string) (out []string, forbidden int, err error) {
	ref := namespace + "/" + name
	for _, cm := range p.Defaults.OpenAPIConfigMaps {
		var obj corev1.ConfigMap
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := p.Reader.Get(rctx, types.NamespacedName{Namespace: p.Namespace, Name: cm}, &obj)
		cancel()
		switch {
		case apierrors.IsNotFound(err):
			p.Log.V(1).Info("interface definition ConfigMap not mounted: not found", "configMap", cm)
			continue
		case apierrors.IsForbidden(err):
			forbiddenDefinitions.WithLabelValues(cm).Inc()
			forbidden++
			p.Log.Info("interface definition ConfigMap not mounted: the control plane may not read it; check the chart's openapi Role", "configMap", cm)
			continue
		case err != nil:
			return nil, 0, fmt.Errorf("reading definition ConfigMap %s: %w", cm, err)
		}
		if slices.Contains(strings.Split(strings.ReplaceAll(obj.Annotations[DefinitionForAnnotation], " ", ""), ","), ref) {
			out = append(out, cm)
		}
	}
	slices.Sort(out)
	return out, forbidden, nil
}
