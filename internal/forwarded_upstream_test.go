/*
 * Copyright 2024 Jonas Kaninda — Apache-2.0
 */

package internal

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jkaninda/goma-gateway/internal/config"
	"github.com/jkaninda/goma-gateway/internal/middlewares"
)

func trustProxies(t *testing.T, headers []string, proxies ...string) {
	t.Helper()
	previous := middlewares.TrustedProxyConfig
	t.Cleanup(func() { middlewares.TrustedProxyConfig = previous })
	pc := &config.ProxyConfig{Enabled: len(proxies) > 0, TrustedProxies: proxies, IPHeaders: headers}
	initialized, err := pc.Init()
	if len(proxies) > 0 && err != nil {
		t.Fatal(err)
	}
	middlewares.TrustedProxyConfig = initialized
}

type seen struct {
	forwardedFor []string
	realIP       string
	host         string
	path         string
	query        string
	forwarded    string
}

func proxyOnce(t *testing.T, pr *ProxyRoute, req *http.Request) seen {
	t.Helper()
	var got seen
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = seen{forwardedFor: r.Header.Values("X-Forwarded-For"), realIP: r.Header.Get("X-Real-IP"), host: r.Host,
			path: r.URL.Path, query: r.URL.RawQuery, forwarded: r.Header.Get("Forwarded")}
	}))
	t.Cleanup(upstream.Close)
	if pr.target == "" && len(pr.backends) == 0 {
		pr.target = upstream.URL
	} else {
		pr.target = upstream.URL + pr.target
	}
	rec := httptest.NewRecorder()
	pr.ProxyHandler()(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("proxy answered %d", rec.Code)
	}
	return got
}

// A backend that trusts only Goma reads X-Forwarded-For from the right, so an appended CDN edge would pass for the client.
func TestUpstreamSeesResolvedClientOnly(t *testing.T) {
	const client, edge = "198.51.100.7", "173.245.48.10"

	t.Run("behind a trusted CDN", func(t *testing.T) {
		trustProxies(t, []string{"CF-Connecting-IP", "X-Forwarded-For"}, "173.245.48.0/20")
		req := httptest.NewRequest(http.MethodGet, "http://console.example.com/", nil)
		req.RemoteAddr = edge + ":443"
		req.Header.Set("CF-Connecting-IP", client)
		req.Header.Set("X-Forwarded-For", client)
		got := proxyOnce(t, &ProxyRoute{name: "r"}, req)
		if len(got.forwardedFor) != 1 || got.forwardedFor[0] != client {
			t.Fatalf("X-Forwarded-For = %q, want exactly %q", got.forwardedFor, client)
		}
		if got.realIP != client {
			t.Fatalf("X-Real-IP = %q", got.realIP)
		}
	})

	t.Run("direct client with a spoofed header", func(t *testing.T) {
		trustProxies(t, nil)
		req := httptest.NewRequest(http.MethodGet, "http://console.example.com/", nil)
		req.RemoteAddr = "203.0.113.9:5000"
		req.Header.Set("X-Forwarded-For", "1.2.3.4")
		req.Header.Set("Forwarded", "for=1.2.3.4")
		got := proxyOnce(t, &ProxyRoute{name: "r"}, req)
		if len(got.forwardedFor) != 1 || got.forwardedFor[0] != "203.0.113.9" {
			t.Fatalf("X-Forwarded-For = %q, want the socket address only", got.forwardedFor)
		}
		if got.forwarded != "" {
			t.Fatalf("a client-sent Forwarded header reached the upstream: %q", got.forwarded)
		}
	})
}

func TestUpstreamHostAndPath(t *testing.T) {
	trustProxies(t, nil)
	t.Run("host rewritten to the backend by default", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://console.example.com/x?q=1", nil)
		pr := &ProxyRoute{name: "r", target: "/base"}
		got := proxyOnce(t, pr, req)
		if got.host == "console.example.com" {
			t.Fatalf("host %q: forwardHostHeaders is off, the backend host is expected", got.host)
		}
		if got.path != "/base/x" || got.query != "q=1" {
			t.Fatalf("path %q query %q, want /base/x and q=1", got.path, got.query)
		}
	})
	t.Run("host kept with forwardHostHeaders", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://console.example.com/", nil)
		pr := &ProxyRoute{name: "r", security: Security{ForwardHostHeaders: true}}
		if got := proxyOnce(t, pr, req); got.host != "console.example.com" {
			t.Fatalf("host %q, want the client's", got.host)
		}
	})
}
