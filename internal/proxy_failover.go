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
	"io"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
)

// failoverTransport retries a request once on another backend when no connection to the first could be made.
type failoverTransport struct {
	http.RoundTripper
	route    *ProxyRoute
	in       *http.Request
	endpoint string
	// outURL is the outgoing URL before a backend's own scheme, host and base path are joined to it.
	outURL url.URL
}

// attach makes proxy send its request through t.
func (t *failoverTransport) attach(proxy *httputil.ReverseProxy) {
	rewrite := proxy.Rewrite
	proxy.Rewrite = func(p *httputil.ProxyRequest) {
		t.outURL = *p.Out.URL
		rewrite(p)
	}
	proxy.Transport = t
}

func (t *failoverTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// The transport redials when a kept-alive connection turns out to be stale, so only its last attempt counts.
	var connected atomic.Bool
	first := req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GetConn: func(string) { connected.Store(false) },
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	}))
	if req.Body != nil && req.Body != http.NoBody {
		// A transport closes the body even when it never connected, and the retry still needs it.
		first.Body = io.NopCloser(req.Body)
	}
	resp, err := t.RoundTripper.RoundTrip(first)
	if err == nil || connected.Load() || req.Context().Err() != nil {
		return resp, err
	}

	backend, target := t.route.selectOther(t.in, t.endpoint)
	if backend == nil {
		return nil, err
	}
	recordBackendFailure(req.Context(), t.endpoint, err)
	logger.Warn("Could not connect to backend, trying another",
		"route", t.route.name, "backend", t.endpoint, "next", backend.Endpoint, "error", err)
	t.use(backend.Endpoint)
	return t.RoundTripper.RoundTrip(t.retarget(req, target))
}

// use records the endpoint now serving the request, for health tracking and analytics.
func (t *failoverTransport) use(endpoint string) {
	t.endpoint = endpoint
	if sel, ok := t.in.Context().Value(CtxSelectedBackend).(*selectedBackend); ok {
		sel.endpoint = endpoint
	}
}

func (t *failoverTransport) retarget(req *http.Request, target *url.URL) *http.Request {
	out := req.Clone(req.Context())
	outURL := t.outURL
	out.URL = &outURL
	(&httputil.ProxyRequest{In: t.in, Out: out}).SetURL(target)
	out.Host = req.Host
	if !t.route.security.ForwardHostHeaders {
		out.Host = target.Host
	}
	return out
}

// selectOther picks a backend by the route's own strategy, leaving out the endpoint that just failed.
func (pr *ProxyRoute) selectOther(r *http.Request, failed string) (*Backend, *url.URL) {
	others := make(Backends, 0, len(pr.backends))
	for _, backend := range pr.backends {
		if backend.Endpoint != failed {
			others = append(others, backend)
		}
	}

	var backend *Backend
	switch {
	case pr.canaryBased:
		if backend = others.SelectCanaryBackend(r); backend == nil {
			backend = others.selectFromNonExclusivePool(r)
		}
	case pr.weightedBased:
		backend = others.SelectBackend()
	default:
		backend = others.getNextAvailableBackend(&pr.roundRobin, others.availableBackendCount())
	}
	if backend == nil {
		return nil, nil
	}
	target, err := url.Parse(backend.Endpoint)
	if err != nil {
		logger.Error("Error parsing backend URL", "route", pr.name, "error", err)
		return nil, nil
	}
	return backend, target
}
