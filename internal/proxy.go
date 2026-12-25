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
	"crypto/tls"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jkaninda/goma-gateway/internal/middlewares"
	"github.com/jkaninda/goma-gateway/util"
)

// ProxyHandler is the main handler for proxying incoming HTTP requests.
// It handles method validation, CORS headers, backend selection, and request rewriting.
func (pr *ProxyRoute) ProxyHandler() http.HandlerFunc {
	transport := pr.createProxyTransport()

	return func(w http.ResponseWriter, r *http.Request) {
		contentType := getContentType(r)
		origin := r.Header.Get("Origin")

		// Validate if the HTTP method is allowed
		if !pr.validateMethod(r.Method, w, r, contentType) {
			return
		}
		if pr.handlePreflight(w, r, origin) {
			return
		}

		// Set headers for forwarding client information
		pr.forwardedHeaders(r)

		// Create a reverse proxy based on the configuration
		proxy, endpoint, err := pr.createProxy(r, contentType, w)
		if err != nil {
			return
		}
		// Rewrite the request path if necessary
		pr.rewritePath(r)

		proxy.Transport = transport

		// Set a custom header to indicate the request is proxied
		w.Header().Set("Proxied-By", util.GatewayName)

		// Set a custom error handler for proxy errors. On a multi-backend route
		// it also credits connection failures to the selected endpoint, so one
		// that stops answering is taken out of rotation instead of keeping its
		// share of the traffic for as long as it stays down.
		proxy.ErrorHandler = ProxyErrorHandler
		if endpoint != "" {
			failover := &failoverTransport{RoundTripper: transport, route: pr, in: r}
			failover.use(endpoint)
			failover.attach(proxy)
			proxy.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
				recordBackendFailure(req.Context(), failover.endpoint, err)
				ProxyErrorHandler(w, req, err)
			}
			// Any response, including a 500, means the endpoint is reachable.
			proxy.ModifyResponse = func(*http.Response) error {
				passiveBackendHealth.recordSuccess(failover.endpoint)
				return nil
			}
		}

		// Forward the request to the selected backend
		proxy.ServeHTTP(w, r)
	}
}

// validateMethod checks if the HTTP method is allowed for the request.
// Returns false and sends an error response if the method is not allowed.
func (pr *ProxyRoute) validateMethod(method string, w http.ResponseWriter, r *http.Request, contentType string) bool {
	if len(pr.methods) == 0 {
		return true
	}
	if !slices.Contains(pr.methods, method) {
		logger.Warn("Method not allowed", "method", method, "allowed_methods", pr.methods)
		middlewares.RespondWithError(w, r, http.StatusMethodNotAllowed,
			"405 "+method+" method not allowed", pr.origins, contentType)
		return false
	}
	return true
}

// handlePreflight handles preflight requests (OPTIONS) for CORS.
// Returns true if the request is a preflight request and has been handled.
func (pr *ProxyRoute) handlePreflight(w http.ResponseWriter, r *http.Request, origin string) bool {
	if pr.shouldHandlePreflight(r) {
		logger.Debug("Handling preflight request,", "origin", origin)
		w.Header().Set(accessControlAllowOrigin, origin)
		// The reflected origin makes this response origin-specific; a shared
		// cache must not replay it for another origin.
		w.Header().Add("Vary", "Origin")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return true
		}
	}

	return false
}

// shouldHandlePreflight checks if this is a valid CORS preflight request that should be handled
func (pr *ProxyRoute) shouldHandlePreflight(r *http.Request) bool {
	// Must be an OPTIONS request
	if r.Method != http.MethodOptions {
		return false
	}
	// Must have Origin header
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	for _, policy := range pr.responseHeaders {
		if policy.Cors != nil && policy.Cors.Enabled {
			if allowedOrigin(policy.Cors.Origins, origin) {
				return true
			}
		}
	}

	return false
}

// forwardedHeaders sets headers for forwarding client information.
func (pr *ProxyRoute) forwardedHeaders(r *http.Request) {
	realIP := middlewares.RealIP(r)
	r.Header.Set("X-Forwarded-Host", r.Host)
	r.Header.Set("X-Forwarded-For", realIP)
	r.Header.Set("X-Real-IP", realIP)
	r.Header.Set("X-Forwarded-Proto", scheme(r))
}

// createProxy creates a reverse proxy based on the configuration.
// It selects between single-host, weighted, or round-robin load balancing, and
// returns the endpoint a load-balanced request was routed to (empty for a
// single-host route, which has nothing to fail over to).
func (pr *ProxyRoute) createProxy(r *http.Request, contentType string, w http.ResponseWriter) (*httputil.ReverseProxy, string, error) {
	logger.Debug("Creating proxy", "route", pr.name, "method", r.Method, "path", r.URL.Path, "contentType", contentType)
	if len(pr.backends) == 0 || len(pr.backends) == 1 {
		if len(pr.backends) == 1 {
			pr.target = pr.backends[0].Endpoint
			logger.Debug("Using single backend proxy", "backends", len(pr.backends))
		}
		logger.Debug("Using  single backend proxy ", "path", pr.path, "target", pr.target)
		proxy, err := pr.createSingleHostProxy(r, contentType, w)
		return proxy, "", err
	}
	if pr.canaryBased {
		return pr.createCanaryProxy(r, contentType, w)
	}
	if pr.weightedBased {
		logger.Debug("Using weighted load balancing strategy", "backends", len(pr.backends))
		return pr.createWeightedProxy(r, contentType, w)
	}
	logger.Debug("Using round-robin load balancing strategy", "backends", len(pr.backends))
	return pr.createRoundRobinProxy(r, contentType, w)
}

// createSingleHostProxy creates a reverse proxy for a single backend.
func (pr *ProxyRoute) createSingleHostProxy(r *http.Request, contentType string, w http.ResponseWriter) (*httputil.ReverseProxy, error) {
	backendURL, err := url.Parse(pr.target)
	if err != nil {
		logger.Error("Error parsing backend URL", "error", err)
		middlewares.RespondWithError(w, r, http.StatusInternalServerError,
			http.StatusText(http.StatusInternalServerError), nil, contentType)
		return nil, err
	}
	// Update the headers to allow for SSL redirection if host forwarding is disabled
	if !pr.security.ForwardHostHeaders {
		logger.Debug(">>> Forwarding host headers disabled")
		r.URL.Scheme = backendURL.Scheme
		r.Host = backendURL.Host
	}
	return newReverseProxy(backendURL), nil
}

// createWeightedProxy creates a reverse proxy using weighted load balancing.
func (pr *ProxyRoute) createWeightedProxy(r *http.Request, contentType string, w http.ResponseWriter) (*httputil.ReverseProxy, string, error) {
	backend, backendURL, err := pr.selectWeighted()
	if err != nil {
		logger.Error("Failed to create weighted reverse proxy", "route", pr.name, "error", err)
		middlewares.RespondWithError(w, r, http.StatusServiceUnavailable,
			"503 service unavailable", pr.origins, contentType)
		return nil, "", err
	}
	// Update the headers to allow for SSL redirection if host forwarding is disabled
	if !pr.security.ForwardHostHeaders {
		logger.Debug(">>> Forwarding host headers disabled")
		r.URL.Scheme = backendURL.Scheme
		r.Host = backendURL.Host
	}
	logger.Debug("Backend Selected",
		"route", pr.name,
		"type", "weighted",
		"backend", backendURL.String())
	return newReverseProxy(backendURL), backend.Endpoint, nil
}

// createRoundRobinProxy creates a reverse proxy using round-robin load balancing.
func (pr *ProxyRoute) createRoundRobinProxy(r *http.Request, contentType string, w http.ResponseWriter) (*httputil.ReverseProxy, string, error) {
	backend, backendURL, err := pr.selectRoundRobin()
	if err != nil {
		logger.Error("Failed to create round-robin reverse proxy", "route", pr.name, "error", err)
		middlewares.RespondWithError(w, r, http.StatusServiceUnavailable,
			"503 service unavailable", pr.origins, contentType)
		return nil, "", err
	}
	// Update the headers to allow for SSL redirection if host forwarding is disabled
	if !pr.security.ForwardHostHeaders {
		logger.Debug(">>> Forwarding host headers disabled")
		r.URL.Scheme = backendURL.Scheme
		r.Host = backendURL.Host
	}
	logger.Debug("Backend Selected",
		"route", pr.name,
		"type", "round-robin",
		"backend", backendURL.String())
	return newReverseProxy(backendURL), backend.Endpoint, nil
}

// createCanaryProxy creates a reverse proxy using canary deployment logic.
func (pr *ProxyRoute) createCanaryProxy(r *http.Request, contentType string, w http.ResponseWriter) (*httputil.ReverseProxy, string, error) {
	if !pr.backends.hasAvailableBackends() {
		logger.Error("No available backends", "route", pr.name)
		middlewares.RespondWithError(w, r, http.StatusServiceUnavailable,
			"503 service unavailable", pr.origins, contentType)
		return nil, "", fmt.Errorf("no available backends for route=%s", pr.name)
	}

	backend := pr.backends.SelectCanaryBackend(r)
	selectionType := "canary-exclusive"
	if backend == nil {
		backend = pr.backends.selectFromNonExclusivePool(r)
		selectionType = "canary-pooled"
	}
	if backend == nil {
		logger.Error("No available stable backends", "route", pr.name)
		middlewares.RespondWithError(w, r, http.StatusServiceUnavailable,
			"503 service unavailable", pr.origins, contentType)
		return nil, "", fmt.Errorf("no available stable backends for route=%s", pr.name)
	}
	// Parse the backend URL and update the request
	backendURL, err := url.Parse(backend.Endpoint)
	if err != nil {
		logger.Error("Error parsing backend URL", "route", pr.name, "error", err)
		middlewares.RespondWithError(w, r, http.StatusInternalServerError,
			http.StatusText(http.StatusInternalServerError), pr.origins, contentType)
		return nil, "", err
	}

	// Update the headers to allow for SSL redirection if host forwarding is disabled
	if !pr.security.ForwardHostHeaders {
		logger.Debug(">>> Forwarding host headers disabled")
		r.URL.Scheme = backendURL.Scheme
		r.Host = backendURL.Host
	}

	logger.Debug("Backend Selected",
		"route", pr.name,
		"type", selectionType,
		"backend", backendURL.String())
	return newReverseProxy(backendURL), backend.Endpoint, nil
}

// createProxyTransport creates custom transport for the reverse proxy.
// It allows insecure SSL verification if enabled in the configuration.
func (pr *ProxyRoute) createProxyTransport() *http.Transport {
	logger.Debug("Creating proxy transport",
		"route", pr.name, "target", pr.target,
		"DisableCompression", pr.networking.Transport.DisableCompression,
		"MaxIdleConns", pr.networking.Transport.MaxIdleConns,
		"MaxIdleConnsPerHost", pr.networking.Transport.MaxIdleConnsPerHost,
		"IdleConnTimeout", pr.networking.Transport.IdleConnTimeout,
		"ForceAttemptHTTP2", pr.networking.Transport.ForceAttemptHTTP2,
		"mTls Enabled", len(pr.clientCerts) > 0 && pr.certPool != nil,
	)
	return &http.Transport{
		DisableCompression:    pr.networking.Transport.DisableCompression,
		MaxIdleConns:          pr.networking.Transport.MaxIdleConns,
		MaxIdleConnsPerHost:   pr.networking.Transport.MaxIdleConnsPerHost,
		MaxConnsPerHost:       pr.networking.Transport.MaxConnsPerHost,
		TLSHandshakeTimeout:   time.Duration(pr.networking.Transport.TLSHandshakeTimeout) * time.Second,
		ResponseHeaderTimeout: time.Duration(pr.networking.Transport.ResponseHeaderTimeout) * time.Second,
		IdleConnTimeout:       time.Duration(pr.networking.Transport.IdleConnTimeout) * time.Second,
		DialContext:           cachedDialer.DialContext,
		ForceAttemptHTTP2:     pr.networking.Transport.ForceAttemptHTTP2,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: pr.security.TLS.InsecureSkipVerify,
			Certificates:       pr.clientCerts,
			RootCAs:            pr.certPool,
			MinVersion:         tls.VersionTLS12,
		},
	}
}

// rewritePath rewrites the request path if it matches the configured prefix.
func (pr *ProxyRoute) rewritePath(r *http.Request) {
	if pr.path == "" || pr.rewrite == "" {
		return
	}

	if strings.HasPrefix(r.URL.Path, pr.path) {
		logger.Debug(">>> Rewriting path", "route", pr.name, "current_path", r.URL.Path, "path", pr.path, "rewrite", pr.rewrite)
		// Trim the matched prefix from the request path
		trimmed := strings.TrimPrefix(r.URL.Path, pr.path)

		newPath := path.Join(pr.rewrite, trimmed)

		if strings.HasSuffix(r.URL.Path, "/") && !strings.HasSuffix(newPath, "/") {
			newPath += "/"
		}
		r.URL.Path = util.ParseURLPath(newPath)
		logger.Debug(">>> Rewrote path", "route", pr.name, "path", pr.path, "rewrite", pr.rewrite, "new_path", r.URL.Path)
	}
}

// NewWeightedReverseProxy creates a reverse proxy that uses a weighted load balancing algorithm.
func (pr *ProxyRoute) NewWeightedReverseProxy(r *http.Request) (*httputil.ReverseProxy, *url.URL, error) {
	_, backendURL, err := pr.selectWeighted()
	if err != nil {
		return nil, nil, err
	}
	return newReverseProxy(backendURL), backendURL, nil
}

// NewRoundRobinReverseProxy creates a reverse proxy that uses a round-robin load balancing algorithm.
func (pr *ProxyRoute) NewRoundRobinReverseProxy(r *http.Request) (*httputil.ReverseProxy, *url.URL, error) {
	_, backendURL, err := pr.selectRoundRobin()
	if err != nil {
		return nil, nil, err
	}
	return newReverseProxy(backendURL), backendURL, nil
}

// selectWeighted picks a backend by weighted randomization.
func (pr *ProxyRoute) selectWeighted() (*Backend, *url.URL, error) {
	if !pr.backends.hasAvailableBackends() {
		logger.Error("No available backends", "route", pr.name)
		return nil, nil, fmt.Errorf("no available backends for route=%s", pr.name)
	}

	backend := pr.backends.SelectBackend()
	if backend == nil {
		return nil, nil, fmt.Errorf("no available backends for route=%s", pr.name)
	}

	backendURL, err := url.Parse(backend.Endpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("error parsing backend URL for route %s: %v", pr.name, err)
	}
	return backend, backendURL, nil
}

// selectRoundRobin picks the next available backend in round-robin order.
func (pr *ProxyRoute) selectRoundRobin() (*Backend, *url.URL, error) {
	availableCount := pr.backends.availableBackendCount()
	if availableCount == 0 {
		logger.Error("No available backends", "route", pr.name)
		return nil, nil, fmt.Errorf("no available backends for route=%s", pr.name)
	}

	backend := pr.backends.getNextAvailableBackend(&pr.roundRobin, availableCount)
	if backend == nil {
		return nil, nil, fmt.Errorf("no available backends for route=%s", pr.name)
	}

	backendURL, err := url.Parse(backend.Endpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("error parsing backend URL for route %s: %v", pr.name, err)
	}
	return backend, backendURL, nil
}

// TotalWeight calculates the total weight of all backends.
func (b Backends) TotalWeight() int {
	total := 0
	for _, backend := range b {
		if b.isUnavailable(backend) {
			continue
		}
		total += backend.Weight
	}
	return total
}

// SelectBackend selects a backend based on weighted randomization.
func (b Backends) SelectBackend() *Backend {
	totalWeight := b.TotalWeight()
	if totalWeight == 0 {
		return nil
	}
	r := rand.Intn(totalWeight)

	for _, backend := range b {
		if b.isUnavailable(backend) {
			continue
		}
		r -= backend.Weight
		if r < 0 {
			return backend
		}
	}
	return nil
}

// isUnavailable reports whether the health checks have marked this backend
// down. Read straight from the shared registry rather than cached on the
// Backend: the request path must not write to state other requests read.
//
// A passive ejection only counts while some other backend of the set is still
// in rotation. When every backend the active checks consider up has also been
// passively ejected, the ejections are ignored: trying a backend that may have
// recovered beats answering 503 for the rest of the cooldown.
func (b Backends) isUnavailable(backend *Backend) bool {
	if unavailableBackends.isUnavailable(backend.Endpoint) {
		return true
	}
	return passiveBackendHealth.isEjected(backend.Endpoint) && b.hasUnejectedBackend()
}

// hasUnejectedBackend reports whether some backend is neither marked down by
// the active health checks nor passively ejected.
func (b Backends) hasUnejectedBackend() bool {
	for _, backend := range b {
		if !unavailableBackends.isUnavailable(backend.Endpoint) && !passiveBackendHealth.isEjected(backend.Endpoint) {
			return true
		}
	}
	return false
}

// HasPositiveWeight checks if at least one backend has a positive weight.
func (b Backends) HasPositiveWeight() bool {
	for _, backend := range b {
		if backend.Weight > 0 {
			return true
		}
	}
	return false
}
func (b Backends) IsCanaryBased() bool {
	for _, backend := range b {
		if len(backend.Match) > 0 {
			return true
		}
	}
	return false
}

// hasAvailableBackends checks if there are any available backends without creating a new slice.
func (b Backends) hasAvailableBackends() bool {
	for _, backend := range b {
		if !b.isUnavailable(backend) {
			return true
		}
	}
	return false
}

// availableBackendCount returns the count of available backends.
func (b Backends) availableBackendCount() int {
	logger.Debug("Backend availability", "unavailable count", unavailableBackends.count())

	count := 0
	for _, backend := range b {
		if !b.isUnavailable(backend) {
			count++
		}
	}
	logger.Debug("Available backends", "count", count)
	return count
}

// getNextAvailableBackend returns the next available backend using round-robin.
func (b Backends) getNextAvailableBackend(counter *atomic.Uint32, availableCount int) *Backend {
	if availableCount == 0 {
		return nil
	}

	index := counter.Add(1) % uint32(availableCount)
	currentIndex := uint32(0)

	var first *Backend
	for _, backend := range b {
		if !b.isUnavailable(backend) {
			if currentIndex == index {
				return backend
			}
			if first == nil {
				first = backend
			}
			currentIndex++
		}
	}

	// Availability changed between counting and picking (an ejection landed or
	// expired); fall back to the first available backend rather than a 503.
	return first
}

// SelectCanaryBackend returns a matching exclusive canary backend, if any.
func (b Backends) SelectCanaryBackend(r *http.Request) *Backend {
	var winner *Backend
	for _, backend := range b {
		if b.isUnavailable(backend) || len(backend.Match) == 0 || !backend.Exclusive {
			continue
		}
		if !b.matchesRequest(backend, r) {
			continue
		}
		logger.Debug("Exclusive canary matched",
			"endpoint", backend.Endpoint,
			"priority", backend.Priority)

		if winner == nil || backend.Priority > winner.Priority {
			winner = backend
		}
	}
	return winner
}

// selectFromNonExclusivePool merges matching non-exclusive canary backends
// with the stable (non-canary) backends and picks one via weighted selection.
func (b Backends) selectFromNonExclusivePool(r *http.Request) *Backend {
	pool := make(Backends, 0, len(b))
	for _, backend := range b {
		if b.isUnavailable(backend) {
			continue
		}
		if len(backend.Match) == 0 {
			pool = append(pool, backend)
			continue
		}
		if !backend.Exclusive && b.matchesRequest(backend, r) {
			logger.Debug("Non-exclusive canary eligible",
				"endpoint", backend.Endpoint,
				"weight", backend.Weight)
			pool = append(pool, backend)
		}
	}

	if len(pool) == 0 {
		return nil
	}
	return pool.SelectBackend()
}

// matchesRequest checks if a backend's match rules are satisfied by the request.
func (b Backends) matchesRequest(backend *Backend, r *http.Request) bool {
	for _, match := range backend.Match {
		if !b.evaluateMatch(match, r) {
			return false
		}
	}
	return true
}

// evaluateMatch evaluates a single match rule against the request.
func (b Backends) evaluateMatch(match BackendMatch, r *http.Request) bool {
	var value string

	switch match.Source {
	case SourceTypeHeader:
		value = r.Header.Get(match.Name)
	case SourceTypeCookie:
		if cookie, err := r.Cookie(match.Name); err == nil {
			value = cookie.Value
		}
	case SourceTypeQuery:
		value = r.URL.Query().Get(match.Name)
	case SourceTypeIp:
		value = middlewares.RealIP(r)
	default:
		logger.Warn("Unknown source type for canary matching", "source", match.Source)
		return false
	}

	// Evaluate based on operator
	return b.evaluateOperator(match.Operator, value, match.Value)
}

func (b Backends) evaluateOperator(op OperatorType, actualValue, expectedValue string) bool {
	switch op {
	case OperatorEquals:
		return actualValue == expectedValue
	case OperatorNotEquals:
		return actualValue != expectedValue
	case OperatorContains:
		return strings.Contains(actualValue, expectedValue)
	case OperatorNotContains:
		return !strings.Contains(actualValue, expectedValue)
	case OperatorStartsWith:
		return strings.HasPrefix(actualValue, expectedValue)
	case OperatorEndsWith:
		return strings.HasSuffix(actualValue, expectedValue)
	case OperatorRegex:
		matched, err := regexp.MatchString(expectedValue, actualValue)
		if err != nil {
			logger.Error("Invalid regex pattern", "pattern", expectedValue, "error", err)
			return false
		}
		return matched
	case OperatorIn:
		values := strings.Split(expectedValue, ",")
		for _, v := range values {
			if strings.TrimSpace(v) == actualValue {
				return true
			}
		}
		return false
	default:
		logger.Warn("Unknown operator for canary matching", "operator", op)
		return false
	}
}

func newReverseProxy(target *url.URL) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
			for _, h := range forwardedSet {
				if v := r.In.Header.Values(h); len(v) > 0 {
					r.Out.Header[h] = append([]string(nil), v...)
				}
			}
		},
		BufferPool: responseBufferPool,
	}
}
