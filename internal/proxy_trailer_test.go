package internal

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jkaninda/goma-gateway/internal/middlewares"
)

// gRPC carries its status in trailers, announced or not.
func TestProxyForwardsTrailers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		announce bool
		errors   bool
	}{{"announced", true, false}, {"unannounced", false, false}, {"with error interceptor", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				key := http.TrailerPrefix + "Grpc-Status"
				if tc.announce {
					w.Header().Set("Trailer", "Grpc-Status")
					key = "Grpc-Status"
				}
				_, _ = w.Write([]byte("payload"))
				_ = http.NewResponseController(w).Flush()
				w.Header().Set(key, "0")
			}))
			backend.EnableHTTP2 = true
			backend.StartTLS()
			defer backend.Close()

			pr := &ProxyRoute{name: "grpc", path: "/", target: backend.URL, networking: Networking{}}
			pr.networking.Transport.ForceAttemptHTTP2 = true
			pr.security.TLS.InsecureSkipVerify = true
			pr.security.ForwardHostHeaders = true
			pm := &ProxyMiddleware{Name: "grpc"}
			if tc.errors {
				pm.Enabled = true
				pm.Errors = append(pm.Errors, middlewares.RouteError{StatusCode: 502})
			}
			front := httptest.NewUnstartedServer(pm.Wrap(pr.ProxyHandler()))
			front.EnableHTTP2 = true
			front.StartTLS()
			defer front.Close()

			resp, err := front.Client().Post(front.URL+"/svc/Method", "application/grpc", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "payload" {
				t.Fatalf("body = %q, err = %v", body, err)
			}
			if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
				t.Errorf("Grpc-Status trailer = %q, want 0", got)
			}
		})
	}
}
