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
	"crypto/x509"
	"sync/atomic"
)

type ProxyRoute struct {
	name            string
	path            string
	rewrite         string
	target          string
	weightedBased   bool
	canaryBased     bool
	hasHeathCheck   bool
	backends        Backends
	methods         []string
	origins         []string
	security        Security
	certPool        *x509.CertPool
	clientCerts     []tls.Certificate
	networking      Networking
	responseHeaders []ResponseHeader
	// roundRobin is per route: a shared counter lets interleaved traffic pin a route to one backend.
	roundRobin atomic.Uint32
}
