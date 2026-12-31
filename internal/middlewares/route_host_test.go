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

package middlewares

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/jkaninda/njia"
)

func TestMatchRouteHostAgreesWithRouter(t *testing.T) {
	patterns := []string{
		"example.com", "Example.com", "example.com:8443", "*.example.com", "*.example.com:8443",
		"{sub}.example.com", "{sub...}.example.com", "{host...}", "*",
	}
	hosts := []string{
		"example.com", "example.com.", "EXAMPLE.com", "example.com:8443", "a.example.com", "A.Example.com:8443",
		"a.b.example.com", "notexample.com", "example.com.evil.test", "10.0.0.1", "10.0.0.1:8443",
	}
	for _, pattern := range patterns {
		router := njia.New()
		ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		if err := router.Host(pattern).GET("/", ok); err != nil {
			t.Fatalf("register %q: %v", pattern, err)
		}
		for _, host := range hosts {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = host
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			want := rec.Code == http.StatusOK

			hostname, port := splitHost(host)
			if got := matchRouteHost(pattern, hostname, port); got != want {
				t.Errorf("matchRouteHost(%q, %q) = %v, router says %v", pattern, host, got, want)
			}
		}
	}
}

func TestRedirectSchemeHosts(t *testing.T) {
	tests := []struct {
		name     string
		hosts    []string
		host     string
		status   int
		location string
	}{
		{"wildcard", []string{"*.example.com"}, "a.example.com", http.StatusFound, "https://a.example.com/p?x=1"},
		{"wildcard deeper", []string{"*.example.com"}, "a.b.example.com", http.StatusFound, "https://a.b.example.com/p?x=1"},
		{"placeholder", []string{"{sub}.example.com"}, "a.example.com", http.StatusFound, "https://a.example.com/p?x=1"},
		{"exact", []string{"example.com"}, "example.com", http.StatusFound, "https://example.com/p?x=1"},
		{"foreign host uses first literal", []string{"*.example.com", "example.com"}, "evil.test", http.StatusFound, "https://example.com/p?x=1"},
		{"foreign host without literal", []string{"*.example.com"}, "evil.test", http.StatusBadRequest, ""},
		{"unsafe prefix", []string{"*.example.com"}, "evil.test/.example.com", http.StatusBadRequest, ""},
		{"no hosts", nil, "any.test", http.StatusFound, "https://any.test/p?x=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := &RedirectScheme{Scheme: "https", Hosts: tt.hosts}
			req := httptest.NewRequest(http.MethodGet, "/p?x=1", nil)
			req.Host = tt.host
			rec := httptest.NewRecorder()
			rs.Middleware(http.NotFoundHandler()).ServeHTTP(rec, req)
			if rec.Code != tt.status || rec.Header().Get("Location") != tt.location {
				t.Errorf("got %d %q, want %d %q", rec.Code, rec.Header().Get("Location"), tt.status, tt.location)
			}
		})
	}
}

func TestForwardAuthSignInURLOnWildcardRoute(t *testing.T) {
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer authSrv.Close()

	for host, want := range map[string]string{
		"a.example.com": "http://a.example.com/p",
		"evil.test":     "http://example.com/p",
	} {
		f := &ForwardAuth{
			AuthURL: authSrv.URL, AuthSignIn: "https://sso.test/login?rd=", Path: "/", Paths: []string{testAllPaths},
			Hosts: []string{"*.example.com", "example.com"},
		}
		req := httptest.NewRequest(http.MethodGet, "/p", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		f.AuthMiddleware(http.NotFoundHandler()).ServeHTTP(rec, req)
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if got := loc.Query().Get("rd"); rec.Code != http.StatusFound || got != want {
			t.Errorf("host %s: got %d rd=%q, want %q", host, rec.Code, got, want)
		}
	}
}

func TestRedirectHostOnWildcardRoute(t *testing.T) {
	hosts := []string{"*.example.com", "example.com"}
	tests := []struct {
		name     string
		rh       RedirectHost
		host     string
		location string
	}{
		{"fixed host", RedirectHost{Host: "example.com", Hosts: hosts}, "a.example.com", "http://example.com/"},
		{"remove www", RedirectHost{WWW: WWWRemove, Hosts: hosts}, "www.a.example.com", "http://a.example.com/"},
		{"add www on apex", RedirectHost{WWW: WWWAdd, Hosts: hosts}, "example.com", "http://www.example.com/"},
		{"add www leaves subdomains alone", RedirectHost{WWW: WWWAdd, Hosts: hosts}, "a.example.com", ""},
		{"foreign host", RedirectHost{Host: "example.com", Hosts: hosts}, "other.test", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = tt.host
			rec := httptest.NewRecorder()
			tt.rh.Middleware(http.NotFoundHandler()).ServeHTTP(rec, req)
			if got := rec.Header().Get("Location"); got != tt.location {
				t.Errorf("Location = %q, want %q", got, tt.location)
			}
		})
	}
}
