package filemode

import (
	"bytes"
	"context"
	"testing"
)

// The access log service is added when the gateways are built, never to the
// file's model: what a write is compared with stays what the file says.
func TestAccessLogServiceIsBuiltNotParsed(t *testing.T) {
	r, _, path := newRunner(t)
	r.AccessLogService = true
	write(t, path, file(gateway("edge", "Block")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(listenerBytes(t, r, "edge"), []byte("envoy.access_loggers.http_grpc")) {
		t.Fatal("no access log service in the listeners")
	}
	for _, a := range r.Current() {
		if o := a.Gateway.Model.Operations; o != nil && o.AccessLogService {
			t.Fatalf("the model in effect carries it: %+v", o)
		}
	}
	// Merged with what the file sets, which stays as written.
	pp := `{"name":"edge","proxyProtocol":{"from":["10.1.0.0/16"]},"listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}`
	write(t, path, file(pp))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := listenerBytes(t, r, "edge")
	if !bytes.Contains(all, []byte("envoy.access_loggers.http_grpc")) || !bytes.Contains(all, []byte("envoy.filters.listener.proxy_protocol")) {
		t.Fatal("the PROXY protocol or the access log service is lost")
	}
	for _, a := range r.Current() {
		if o := a.Gateway.Model.Operations; o == nil || !o.ProxyProtocol || o.AccessLogService {
			t.Fatalf("the model in effect: %+v", o)
		}
	}
	// And without the switch, none.
	r2, _, path2 := newRunner(t)
	write(t, path2, file(gateway("edge", "Block")))
	if err := r2.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(listenerBytes(t, r2, "edge"), []byte("envoy.access_loggers.http_grpc")) {
		t.Fatal("access log service sent while off")
	}
}

// The headers the settings list reach the gateways, and a change to them is
// delivered without the file changing.
func TestAccessLogHeadersAreDelivered(t *testing.T) {
	r, _, path := newRunner(t)
	r.AccessLogService = true
	headers := []string{"x-tenant"}
	r.AccessLogHeaders = func() []string { return headers }
	write(t, path, file(gateway("edge", "Block")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(listenerBytes(t, r, "edge"), []byte("x-tenant")) {
		t.Fatal("the header is not sent")
	}
	headers = []string{"x-region"}
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := listenerBytes(t, r, "edge")
	if !bytes.Contains(all, []byte("x-region")) || bytes.Contains(all, []byte("x-tenant")) {
		t.Fatal("the new list is not delivered")
	}
	for _, a := range r.Current() {
		if o := a.Gateway.Model.Operations; o != nil && len(o.AccessLogHeaders) > 0 {
			t.Fatalf("the model in effect carries them: %+v", o)
		}
	}
}
