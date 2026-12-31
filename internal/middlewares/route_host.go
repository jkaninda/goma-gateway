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
	"net"
	"net/http"
	"strings"
)

// routeHost returns the host to embed in a redirect, never a client-supplied one the route does not serve; false when none is safe.
func routeHost(r *http.Request, hosts []string) (string, bool) {
	if len(hosts) == 0 {
		return r.Host, true
	}
	hostname, port := splitHost(r.Host)
	fallback := ""
	for _, pattern := range hosts {
		if matchRouteHost(pattern, hostname, port) {
			return r.Host, true
		}
		if fallback == "" && !isHostPattern(pattern) {
			fallback = pattern
		}
	}
	logger.Warn("Request host is not one of the route's configured hosts", "host", r.Host, "using", fallback)
	return fallback, fallback != ""
}

// matchRouteHost mirrors the router's host pattern rules, which njia does not export.
func matchRouteHost(pattern, hostname, port string) bool {
	body, patternPort := splitHost(pattern)
	if patternPort != "" && patternPort != port {
		return false
	}
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	body = strings.ToLower(strings.TrimSuffix(body, "."))
	if !isHostPattern(body) {
		return hostname == body
	}

	placeholder, suffix, named := strings.Cut(body, "}")
	if !named {
		suffix = strings.TrimPrefix(body, "*")
	}
	prefix, ok := strings.CutSuffix(hostname, suffix)
	if !ok || !isHostname(prefix) {
		return false
	}
	singleLabel := named && !strings.HasSuffix(placeholder, "...")
	return !singleLabel || !strings.Contains(prefix, ".")
}

func isHostPattern(host string) bool {
	return strings.ContainsAny(host, "*{")
}

// isHostname guards the client-chosen part of a wildcard match, which ends up in a Location header.
func isHostname(s string) bool {
	if s == "" {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

func splitHost(authority string) (host, port string) {
	if h, p, err := net.SplitHostPort(authority); err == nil {
		return h, p
	}
	return strings.Trim(authority, "[]"), ""
}
