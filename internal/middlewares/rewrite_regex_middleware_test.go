/*
Copyright 2024 Jonas Kaninda

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package middlewares

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
)

func TestRewriteRegexInjectsToken(t *testing.T) {
	cases := []struct {
		name        string
		pattern     string
		replacement string
		path        string
		header      map[string]string
		want        string
	}{
		{
			name:        "workspace name replaced by header value",
			pattern:     `^/v2/[^/]+/(.*)`,
			replacement: `/v2/{{goma.headers.X-Workspace-Id}}/$1`,
			path:        "/v2/acme/frontend/blobs/uploads/",
			header:      map[string]string{"X-Workspace-Id": "ws_1"},
			want:        "/v2/ws_1/frontend/blobs/uploads/",
		},
		{
			name:        "plain regex rewrite still works",
			pattern:     `^/oldpath/(.*)`,
			replacement: `/newpath/$1`,
			path:        "/oldpath/foo",
			want:        "/newpath/foo",
		},
		{
			name:        "missing header resolves to empty",
			pattern:     `^/v2/[^/]+/(.*)`,
			replacement: `/v2/{{goma.headers.X-Workspace-Id}}/$1`,
			path:        "/v2/acme/x",
			want:        "/v2//x",
		},
		{
			name:        "whitespace inside token tolerated",
			pattern:     `^/v2/[^/]+/(.*)`,
			replacement: `/v2/{{ goma.headers.X-Workspace-Id }}/$1`,
			path:        "/v2/acme/x",
			header:      map[string]string{"X-Workspace-Id": "ws_42"},
			want:        "/v2/ws_42/x",
		},
		{
			name:        "query param replaced by query value",
			pattern:     `^/v2/[^/]+/(.*)`,
			replacement: `/v2/{{goma.query.workspace}}/$1`,
			path:        "/v2/acme/frontend?workspace=ws_9",
			want:        "/v2/ws_9/frontend",
		},
		{
			name:        "query param with underscore in name",
			pattern:     `^/v2/[^/]+/(.*)`,
			replacement: `/v2/{{goma.query.workspace_id}}/$1`,
			path:        "/v2/acme/x?workspace_id=ws_7",
			want:        "/v2/ws_7/x",
		},
		{
			name:        "missing query param resolves to empty",
			pattern:     `^/v2/[^/]+/(.*)`,
			replacement: `/v2/{{goma.query.workspace}}/$1`,
			path:        "/v2/acme/x",
			want:        "/v2//x",
		},
		{
			name:        "header and query tokens combined",
			pattern:     `^/v2/[^/]+/(.*)`,
			replacement: `/v2/{{goma.headers.X-Workspace-Id}}/{{goma.query.env}}/$1`,
			path:        "/v2/acme/x?env=prod",
			header:      map[string]string{"X-Workspace-Id": "ws_1"},
			want:        "/v2/ws_1/prod/x",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := &RewriteRegex{Pattern: tc.pattern, Replacement: tc.replacement}
			var got string
			h := rr.RewriteRegexMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = r.URL.Path
			}))

			req := httptest.NewRequest(http.MethodPost, tc.path, nil)
			for k, v := range tc.header {
				req.Header.Set(k, v)
			}
			h.ServeHTTP(httptest.NewRecorder(), req)

			if got != tc.want {
				t.Fatalf("rewritten path = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRewriteRegexRejectsPathInjection(t *testing.T) {
	const (
		workspacePattern = `^/v2/[^/]+/(.*)`
		headerToken      = `/v2/{{goma.headers.X-Workspace-Id}}/$1`
	)
	cases := []struct {
		name        string
		pattern     string
		replacement string
		path        string
		header      string
		wantStatus  int
	}{
		{"header parent segment", workspacePattern, headerToken, "/v2/acme/admin", "..", http.StatusBadRequest},
		{"header current segment", workspacePattern, headerToken, "/v2/acme/admin", ".", http.StatusBadRequest},
		{"query parent segment", workspacePattern, `/v2/{{goma.query.workspace}}/$1`, "/v2/acme/admin?workspace=..", "", http.StatusBadRequest},
		{"encoded query parent segment", workspacePattern, `/v2/{{goma.query.workspace}}/$1`, "/v2/acme/admin?workspace=%2E%2E", "", http.StatusBadRequest},
		{"dots split between literal and token", workspacePattern, `/v2/.{{goma.headers.X-Workspace-Id}}/$1`, "/v2/acme/admin", ".", http.StatusBadRequest},
		{"trailing token", `^/v2/.*`, `/v2/{{goma.headers.X-Workspace-Id}}`, "/v2/acme", "..", http.StatusBadRequest},
		{"header with separators", workspacePattern, headerToken, "/v2/acme/admin", "../../admin", http.StatusBadRequest},
		{"header with backslash", workspacePattern, headerToken, "/v2/acme/admin", `a\b`, http.StatusBadRequest},
		{"header parent segment with path parameter", workspacePattern, headerToken, "/v2/acme/admin", "..;x", http.StatusBadRequest},
		{"query with encoded separator", workspacePattern, `/v2/{{goma.query.workspace}}/$1`, "/v2/acme/x?workspace=a%2Fadmin", "", http.StatusBadRequest},
		{"capture group", `^/files(.*)`, `/static/$1`, "/files../secret", "", http.StatusBadRequest},
		{"capture group with path parameter", `^/files(.*)`, `/static/$1`, "/files..;x/secret", "", http.StatusBadRequest},
		{"dots inside a name", workspacePattern, headerToken, "/v2/acme/app..min.js", "v1.2", http.StatusOK},
		{"three dots", workspacePattern, headerToken, "/v2/acme/admin", "...", http.StatusOK},
		{"dotfile", workspacePattern, headerToken, "/v2/acme/.well-known/x", "ws_1", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := &RewriteRegex{Pattern: tc.pattern, Replacement: tc.replacement}
			reached := false
			h := rr.RewriteRegexMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))

			req := httptest.NewRequest(http.MethodPost, tc.path, nil)
			if tc.header != "" {
				req.Header.Set("X-Workspace-Id", tc.header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if wantReached := tc.wantStatus == http.StatusOK; reached != wantReached {
				t.Errorf("next handler reached = %v, want %v", reached, wantReached)
			}
		})
	}
}

func TestRewriteRegexEscapesTokenOnce(t *testing.T) {
	var got string
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.RequestURI }))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) }}

	cases := []struct {
		name, path, value, want string
	}{
		{"space", "/v2/acme/x", "a b", "/v2/a%20b/x"},
		{"percent", "/v2/acme/x", "100%", "/v2/100%25/x"},
		{"already encoded value stays literal", "/v2/acme/x", "%2e%2e", "/v2/%252e%252e/x"},
		{"query and fragment delimiters", "/v2/acme/x", "a?b#c", "/v2/a%3Fb%23c/x"},
		{"path parameter delimiter", "/v2/acme/x", "a;b", "/v2/a%3Bb/x"},
		{"non-ASCII", "/v2/acme/x", "é", "/v2/%C3%A9/x"},
		{"escaped capture group", "/v2/acme/my%20file%25", "a b", "/v2/a%20b/my%20file%25"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := &RewriteRegex{Pattern: `^/v2/[^/]+/(.*)`, Replacement: `/v2/{{goma.headers.X-Workspace-Id}}/$1`}
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("X-Workspace-Id", tc.value)
			rec := httptest.NewRecorder()
			got = ""
			rr.RewriteRegexMiddleware(proxy).ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || got != tc.want {
				t.Errorf("status %d, upstream received %q, want %q", rec.Code, got, tc.want)
			}
		})
	}
}
