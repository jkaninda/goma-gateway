/*
 * Copyright 2024 Jonas Kaninda
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package internal

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tryUntilRetried sends requests until one starts on the dead backend, and returns that response.
func tryUntilRetried(t *testing.T, pr *ProxyRoute, dead string, newReq func() *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	passiveBackendHealth.configure(1, time.Minute, true)
	handler := pr.ProxyHandler()
	for range 50 {
		rec := httptest.NewRecorder()
		handler(rec, newReq())
		if passiveBackendHealth.isEjected(dead) {
			return rec
		}
	}
	t.Fatal("no request was routed to the dead backend")
	return nil
}

func TestRoundRobinIsPerRoute(t *testing.T) {
	resetPassiveHealth(t)
	backends := Backends{{Endpoint: "http://a:8080"}, {Endpoint: "http://b:8080"}}
	one := &ProxyRoute{name: "one", backends: backends}
	two := &ProxyRoute{name: "two", backends: backends}
	got := map[string]int{}
	for range 10 {
		b, _, err := one.selectRoundRobin()
		if err != nil {
			t.Fatal(err)
		}
		got[b.Endpoint]++
		if _, _, err := two.selectRoundRobin(); err != nil {
			t.Fatal(err)
		}
	}
	if got["http://a:8080"] != 5 || got["http://b:8080"] != 5 {
		t.Fatalf("split = %v, want 5 each with another route's traffic interleaved", got)
	}
}

func TestFailoverResendsTheWholeRequest(t *testing.T) {
	for _, forwardHost := range []bool{false, true} {
		resetPassiveHealth(t)
		var method, uri, host, body string
		live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			method, uri, host, body = r.Method, r.URL.RequestURI(), r.Host, string(b)
		}))
		dead := deadEndpoint(t)
		pr := &ProxyRoute{
			name: "r", path: "/api", rewrite: "/v1", security: Security{ForwardHostHeaders: forwardHost},
			backends: Backends{{Endpoint: dead + "/old"}, {Endpoint: live.URL + "/base"}},
		}
		sel := &selectedBackend{}
		rec := tryUntilRetried(t, pr, dead+"/old", func() *http.Request {
			req := httptest.NewRequest(http.MethodPost, "http://app.example.com/api/items?x=1", strings.NewReader("payload"))
			return req.WithContext(context.WithValue(req.Context(), CtxSelectedBackend, sel))
		})
		wantHost := strings.TrimPrefix(live.URL, "http://")
		if forwardHost {
			wantHost = "app.example.com"
		}
		if rec.Code != http.StatusOK || method != http.MethodPost || uri != "/base/v1/items?x=1" || body != "payload" || host != wantHost {
			t.Errorf("forwardHost=%v: %d %s %s host=%s body=%q", forwardHost, rec.Code, method, uri, host, body)
		}
		if sel.endpoint != live.URL+"/base" {
			t.Errorf("selected backend = %q, want the one that answered", sel.endpoint)
		}
		live.Close()
	}
}

func TestFailoverGivesUpAfterOneRetry(t *testing.T) {
	resetPassiveHealth(t)
	passiveBackendHealth.configure(100, time.Minute, true)
	pr := &ProxyRoute{name: "r", backends: Backends{
		{Endpoint: deadEndpoint(t)}, {Endpoint: deadEndpoint(t)}, {Endpoint: deadEndpoint(t)},
	}}
	rec := httptest.NewRecorder()
	pr.ProxyHandler()(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
	passiveBackendHealth.mu.RLock()
	defer passiveBackendHealth.mu.RUnlock()
	tried := 0
	for _, b := range pr.backends {
		tried += passiveBackendHealth.failures[b.Endpoint]
	}
	if tried != 2 {
		t.Errorf("attempts = %d, want 2, each counted once", tried)
	}
}

func TestFailoverSkipsBackendsThatTakeNoTraffic(t *testing.T) {
	resetPassiveHealth(t)
	var hits atomic.Int32
	standby := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer standby.Close()
	never := []BackendMatch{{Source: SourceTypeHeader, Name: "X-Canary", Operator: OperatorEquals, Value: "1"}}
	for name, pr := range map[string]*ProxyRoute{
		"zero weight":      {weightedBased: true, backends: Backends{{Endpoint: deadEndpoint(t), Weight: 1}, {Endpoint: standby.URL}}},
		"unmatched canary": {canaryBased: true, backends: Backends{{Endpoint: deadEndpoint(t), Weight: 1}, {Endpoint: standby.URL, Weight: 1, Match: never}}},
	} {
		rec := httptest.NewRecorder()
		pr.ProxyHandler()(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusBadGateway || hits.Load() != 0 {
			t.Errorf("%s: status = %d, hits = %d; want 502 and no request", name, rec.Code, hits.Load())
		}
	}
}

// The backend may already have acted on a request it received, so that request must not be sent again.
func TestFailoverNeverRepeatsARequestThatWasSent(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		resetPassiveHealth(t)
		passiveBackendHealth.configure(100, time.Minute, true)
		var hits atomic.Int32
		drop := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if h2 != (r.ProtoMajor == 2) {
				t.Errorf("proto = %s, h2 = %v", r.Proto, h2)
			}
			_, _ = io.ReadAll(r.Body)
			panic(http.ErrAbortHandler)
		})
		backends := make(Backends, 0, 2)
		for range 2 {
			srv := httptest.NewUnstartedServer(drop)
			srv.EnableHTTP2 = h2
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
			srv.StartTLS()
			defer srv.Close()
			backends = append(backends, &Backend{Endpoint: srv.URL})
		}
		pr := &ProxyRoute{name: "r", backends: backends}
		pr.security.TLS.InsecureSkipVerify = true
		pr.networking.Transport.ForceAttemptHTTP2 = h2
		handler := pr.ProxyHandler()
		const sent = 6
		for range sent {
			rec := httptest.NewRecorder()
			handler(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("pay")))
			if rec.Code == http.StatusOK {
				t.Errorf("h2=%v: got 200 from a dropped request", h2)
			}
		}
		if hits.Load() != sent {
			t.Errorf("h2=%v: backends saw %d requests for %d sent", h2, hits.Load(), sent)
		}
	}
}

// A replica that was serving and then went away leaves stale kept-alive connections behind.
func TestFailoverAfterABackendStops(t *testing.T) {
	resetPassiveHealth(t)
	ok := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.ReadAll(r.Body) })
	a, b := httptest.NewServer(ok), httptest.NewServer(ok)
	defer b.Close()
	pr := &ProxyRoute{name: "r", backends: Backends{{Endpoint: a.URL}, {Endpoint: b.URL}}}
	handler := pr.ProxyHandler()
	for i := range 40 {
		if i == 10 {
			a.Close()
		}
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x")))
		if rec.Code != http.StatusOK {
			t.Errorf("request %d: status %d", i, rec.Code)
		}
	}
}
