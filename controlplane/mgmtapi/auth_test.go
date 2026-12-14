package mgmtapi

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestKubeAuthenticatorCachesSuccessOnly(t *testing.T) {
	cs := kfake.NewClientset()
	calls := 0
	cs.PrependReactor("create", "tokenreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		calls++
		tr := a.(k8stesting.CreateAction).GetObject().(*authnv1.TokenReview)
		if tr.Spec.Token == "good" {
			tr.Status = authnv1.TokenReviewStatus{Authenticated: true, User: authnv1.UserInfo{Username: "alice", Groups: []string{"g"}}}
		}
		return true, tr, nil
	})
	a := &KubeAuthenticator{Client: cs}
	for range 3 {
		if u, err := a.Authenticate(context.Background(), "good"); err != nil || u.Name != "alice" {
			t.Fatal(u, err)
		}
	}
	for range 3 {
		if _, err := a.Authenticate(context.Background(), "bad"); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal(err)
		}
	}
	// One review for the accepted token, one per attempt for the refused.
	if calls != 4 {
		t.Errorf("%d reviews", calls)
	}
}

func TestKubeAuthorizerKeysWholeUser(t *testing.T) {
	cs := kfake.NewClientset()
	calls := 0
	cs.PrependReactor("create", "subjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		calls++
		sar := a.(k8stesting.CreateAction).GetObject().(*authzv1.SubjectAccessReview)
		// Allowed only for the group "admins".
		for _, g := range sar.Spec.Groups {
			if g == "admins" {
				sar.Status.Allowed = true
			}
		}
		return true, sar, nil
	})
	z := &KubeAuthorizer{Client: cs}
	at := Attributes{Group: "mxwaf.matrixplus.io", Resource: "wafpolicies", Verb: "get", Namespace: "shop", Name: "a"}
	admin := User{Name: "alice", Groups: []string{"admins"}}
	plain := User{Name: "alice"}
	for range 3 {
		if ok, _ := z.Allowed(context.Background(), admin, at); !ok {
			t.Fatal("admin refused")
		}
		if ok, _ := z.Allowed(context.Background(), plain, at); ok {
			t.Fatal("the same name without the group was allowed")
		}
	}
	if calls != 2 {
		t.Errorf("%d reviews", calls)
	}
}

// The reviewer's collisions: empty strings must not stand for structure.
func TestUserKeyHasNoCollisions(t *testing.T) {
	pairs := [][2]User{
		{{Name: "a", Groups: []string{"", "k"}}, {Name: "a", Extra: map[string][]string{"k": {}}}},
		{{Name: "a", Extra: map[string][]string{"a": {"", "b"}}}, {Name: "a", Extra: map[string][]string{"a": {}, "b": {}}}},
	}
	for _, p := range pairs {
		if p[0].key() == p[1].key() {
			t.Errorf("%+v and %+v share a key", p[0], p[1])
		}
	}
}

func TestJWTExpiryShortensCache(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	soon := time.Now().Add(5 * time.Second).Unix()
	tok := enc(`{"alg":"RS256"}`) + "." + enc(fmt.Sprintf(`{"exp":%d}`, soon)) + ".sig"
	if got := jwtExpiry(tok); got.Unix() != soon {
		t.Errorf("%v", got)
	}
	for _, other := range []string{"opaque", "a.b", enc("x") + ".!!.c", enc("{}") + "." + enc(`{"sub":"x"}`) + ".s"} {
		if !jwtExpiry(other).IsZero() {
			t.Errorf("%q: %v", other, jwtExpiry(other))
		}
	}
	c := newCache[int](time.Minute)
	c.putUntil("k", 1, time.Now().Add(-time.Second))
	if _, ok := c.get("k"); ok {
		t.Error("an expired token was cached")
	}
	now := time.Now()
	c.now = func() time.Time { return now }
	c.putUntil("k", 1, now.Add(5*time.Second))
	c.now = func() time.Time { return now.Add(6 * time.Second) }
	if _, ok := c.get("k"); ok {
		t.Error("the cache outlived the token")
	}
}

// Reviews beyond the bound are refused at once, not queued.
func TestReviewGate(t *testing.T) {
	cs := kfake.NewClientset()
	release := make(chan struct{})
	cs.PrependReactor("create", "tokenreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		<-release
		return true, a.(k8stesting.CreateAction).GetObject(), nil
	})
	a := &KubeAuthenticator{Client: cs}
	a.init()
	done := make(chan struct{})
	for i := range reviewsAtOnce {
		go func() {
			_, _ = a.Authenticate(context.Background(), fmt.Sprint("t", i))
			done <- struct{}{}
		}()
	}
	// Only once every slot is taken: an extra call that got a slot would
	// wait for the release below like the others.
	deadline := time.Now().Add(5 * time.Second)
	for len(a.gate) < reviewsAtOnce {
		if time.Now().After(deadline) {
			t.Fatal("the slots never filled")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := a.Authenticate(context.Background(), "extra"); !errors.Is(err, ErrBusy) {
		t.Errorf("over the bound: %v", err)
	}
	close(release)
	for range reviewsAtOnce {
		<-done
	}
}
