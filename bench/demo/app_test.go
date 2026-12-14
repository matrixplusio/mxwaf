package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func do(t *testing.T, h http.Handler, method, target string, body io.Reader, ctype string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, body)
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestLogin(t *testing.T) {
	h := authRoutes("demo", "0123456789abcdef")
	if w := do(t, h, "POST", "/api/login", strings.NewReader(`{"username":"demo","password":"0123456789abcdef"}`), "application/json"); w.Code != 200 {
		t.Fatalf("good login: %d", w.Code)
	}
	if w := do(t, h, "POST", "/api/login", strings.NewReader(`{"username":"demo","password":"wrong"}`), "application/json"); w.Code != 401 {
		t.Fatalf("bad login: %d", w.Code)
	}
	if w := do(t, h, "POST", "/api/login", strings.NewReader(strings.Repeat("x", maxLoginBody+1)), "application/json"); w.Code != 400 {
		t.Fatalf("oversized: %d", w.Code)
	}
}

func TestCatalogPaging(t *testing.T) {
	h := catalogRoutes()
	w := do(t, h, "GET", "/api/items?page=2&size=10", nil, "")
	var out struct {
		Total int    `json:"total"`
		Items []item `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Items) != 10 || out.Items[0].ID != 11 || out.Total != catalogLength {
		t.Fatalf("got %d %v %+v", w.Code, err, out)
	}
	for _, q := range []string{"size=0", "size=101", "page=0", "page=1001", "q=" + strings.Repeat("a", maxQuery+1)} {
		if w := do(t, h, "GET", "/api/items?"+q, nil, ""); w.Code != 400 {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
}

func TestStaticHasNoFileSystem(t *testing.T) {
	h := catalogRoutes()
	if w := do(t, h, "GET", "/static/app.js", nil, ""); w.Code != 200 {
		t.Fatalf("asset: %d", w.Code)
	}
	for _, p := range []string{"/static/..%2f..%2fetc%2fpasswd", "/static/%2e%2e%2fgo.mod", "/static/main.go"} {
		if w := do(t, h, "GET", p, nil, ""); w.Code == 200 {
			t.Errorf("%s served", p)
		}
	}
}

func TestUpload(t *testing.T) {
	h := uploadRoutes()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "a.txt")
	_, _ = fw.Write([]byte("hello"))
	_ = mw.Close()
	w := do(t, h, "POST", "/api/upload", &buf, mw.FormDataContentType())
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"bytes":5`) {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if w := do(t, h, "POST", "/api/upload", strings.NewReader(strings.Repeat("x", maxUpload+1)), "application/octet-stream"); w.Code != 413 {
		t.Fatalf("oversized: %d", w.Code)
	}
}

func TestOrder(t *testing.T) {
	if _, err := order(context.Background(), []byte("ord-1")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "../x", strings.Repeat("a", maxOrderID+1), "1;ls"} {
		if _, err := order(context.Background(), []byte(id)); err == nil {
			t.Errorf("%q accepted", id)
		}
	}
}

func TestMixShares(t *testing.T) {
	b, err := os.ReadFile("mix.json")
	if err != nil {
		t.Fatal(err)
	}
	var mix struct {
		Host string `json:"host"`
		HTTP []struct {
			Name   string  `json:"name"`
			Share  float64 `json:"share"`
			Expect string  `json:"expect"`
		} `json:"http"`
		GRPC []struct {
			Share  float64 `json:"share"`
			Expect string  `json:"expect"`
		} `json:"grpc"`
	}
	if err := json.Unmarshal(b, &mix); err != nil {
		t.Fatal(err)
	}
	sum, attacks := 0.0, 0.0
	for _, e := range mix.HTTP {
		sum += e.Share
		if e.Expect == "block" {
			attacks += e.Share
		} else if e.Expect != "pass" {
			t.Errorf("%s: expect %q", e.Name, e.Expect)
		}
	}
	for _, e := range mix.GRPC {
		sum += e.Share
	}
	if math.Abs(sum-100) > 1e-9 || attacks <= 0 || attacks > 5 || !strings.HasSuffix(mix.Host, ".example.com") {
		t.Fatalf("sum %v attacks %v host %q", sum, attacks, mix.Host)
	}
}
