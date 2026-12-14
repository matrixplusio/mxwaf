package mgmtapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

// Forwarder makes writes as the caller, with the caller's own token.
type Forwarder interface {
	Create(ctx context.Context, token, resource, namespace string, object []byte) ([]byte, error)
	Patch(ctx context.Context, token, resource, namespace, name string, patch []byte) ([]byte, error)
	Delete(ctx context.Context, token, resource, namespace, name, resourceVersion, uid string) error
	// Version reads the object's current resourceVersion as the caller.
	Version(ctx context.Context, token, resource, namespace, name string) (string, error)
}

// KubeForwarder sends writes to the cluster's API server as the caller.
//
// Its configuration holds no credentials of the control plane's: it is
// rest.AnonymousClientConfig of the control plane's, which keeps the API
// server's address and CA only, and the caller's bearer token is added to
// each request. A copy of the control plane's own configuration would carry
// its service account token, and the write would be the control plane's.
// No header of the incoming request is passed on, Impersonate-* included.
type KubeForwarder struct {
	config *rest.Config
	base   http.RoundTripper
	// own writes as the control plane itself, for accounts, which have no
	// token: see NewOwnForwarder.
	own bool
}

const writeTimeout = 10 * time.Second

// NewKubeForwarder prepares writes to the API server cfg names.
func NewKubeForwarder(cfg *rest.Config) (*KubeForwarder, error) {
	anon := rest.AnonymousClientConfig(cfg)
	anon.Timeout = writeTimeout
	base, err := rest.TransportFor(anon)
	if err != nil {
		return nil, err
	}
	return &KubeForwarder{config: anon, base: base}, nil
}

// NewOwnForwarder writes as the control plane, with its own credentials:
// for the web UI's accounts, which have no token, after the account's own
// authorisation. What it can write is what the chart grants the control
// plane, the two policies; it never takes a caller's token.
func NewOwnForwarder(cfg *rest.Config) (*KubeForwarder, error) {
	own := rest.CopyConfig(cfg)
	own.Timeout = writeTimeout
	base, err := rest.TransportFor(own)
	if err != nil {
		return nil, err
	}
	// The credentials are in the transport: the configuration that goes
	// with it holds only the address and CA, as for callers' writes.
	return &KubeForwarder{config: rest.AnonymousClientConfig(own), base: base, own: true}, nil
}

type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// writable are the resources writes reach, fixed here so that nothing a
// request carries picks an API group.
var writable = map[string]schema.GroupVersionResource{
	"wafpolicies":    {Group: v1alpha1.GroupVersion.Group, Version: v1alpha1.GroupVersion.Version, Resource: "wafpolicies"},
	"accesspolicies": {Group: v1alpha1.GroupVersion.Group, Version: v1alpha1.GroupVersion.Version, Resource: "accesspolicies"},
	"authpolicies":   {Group: v1alpha1.GroupVersion.Group, Version: v1alpha1.GroupVersion.Version, Resource: "authpolicies"},
	"ipgroups":       {Group: v1alpha1.GroupVersion.Group, Version: v1alpha1.GroupVersion.Version, Resource: "ipgroups"},
	"httproutes":     {Group: gatewayGroup, Version: "v1", Resource: "httproutes"},
}

func (f *KubeForwarder) resource(token, resource, namespace string) (dynamic.ResourceInterface, error) {
	var transport http.RoundTripper = bearerTransport{base: f.base, token: token}
	switch {
	case f.own && token != "":
		return nil, errors.New("the control plane's own writes take no caller's token")
	case f.own:
		transport = f.base
	case token == "":
		return nil, errors.New("a caller's write needs the caller's token")
	}
	client, err := dynamic.NewForConfigAndClient(f.config, &http.Client{
		Transport: transport,
		Timeout:   writeTimeout,
		// The target is the API server and nothing else: a redirect would
		// carry the caller's token and the request to wherever it points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
	if err != nil {
		return nil, err
	}
	gvr, ok := writable[resource]
	if !ok {
		return nil, fmt.Errorf("%q is not written through the API", resource)
	}
	return client.Resource(gvr).Namespace(namespace), nil
}

// Create implements Forwarder, with the API server's strictest field check.
func (f *KubeForwarder) Create(ctx context.Context, token, resource, namespace string, object []byte) ([]byte, error) {
	r, err := f.resource(token, resource, namespace)
	if err != nil {
		return nil, err
	}
	u := &unstructured.Unstructured{}
	if err := u.UnmarshalJSON(object); err != nil {
		return nil, err
	}
	out, err := r.Create(ctx, u, metav1.CreateOptions{FieldValidation: "Strict"})
	if err != nil {
		return nil, err
	}
	return out.MarshalJSON()
}

// Patch implements Forwarder with a JSON patch.
func (f *KubeForwarder) Patch(ctx context.Context, token, resource, namespace, name string, patch []byte) ([]byte, error) {
	r, err := f.resource(token, resource, namespace)
	if err != nil {
		return nil, err
	}
	out, err := r.Patch(ctx, name, types.JSONPatchType, patch, metav1.PatchOptions{FieldValidation: "Strict"})
	if err != nil {
		return nil, err
	}
	return out.MarshalJSON()
}

// Delete implements Forwarder; the version and uid last read are
// preconditions.
func (f *KubeForwarder) Delete(ctx context.Context, token, resource, namespace, name, resourceVersion, uid string) error {
	r, err := f.resource(token, resource, namespace)
	if err != nil {
		return err
	}
	uidv := types.UID(uid)
	return r.Delete(ctx, name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uidv, ResourceVersion: &resourceVersion}})
}

// Version implements Forwarder.
func (f *KubeForwarder) Version(ctx context.Context, token, resource, namespace, name string) (string, error) {
	r, err := f.resource(token, resource, namespace)
	if err != nil {
		return "", err
	}
	out, err := r.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	return out.GetResourceVersion(), nil
}
