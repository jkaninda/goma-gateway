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
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jkaninda/goma-gateway/internal/metrics"
	"github.com/jkaninda/goma-gateway/pkg/certmanager"
	"github.com/jkaninda/goma-gateway/pkg/dns"
	logger2 "github.com/jkaninda/logger"
)

// defaultDNSCacheTTL is the fallback DNS cache entry lifetime when none is configured.
const defaultDNSCacheTTL = 5 * time.Minute

var (
	// counter is used for the round-robin load balancer.
	counter uint32
	// unavailableBackends keeps track of backend endpoints marked as unavailable.
	unavailableBackends = newBackendHealth()
	// passiveBackendHealth ejects endpoints that fail to answer, using live
	// traffic. The active health checks only run for routes that declare one.
	passiveBackendHealth = newPassiveHealth(defaultPassiveMaxFails, defaultPassiveEjectFor)
	// responseBufferPool is shared by every reverse proxy the gateway builds.
	responseBufferPool = newProxyBufferPool()

	// countryHeaderOn turns CountryHeader on. Read from GeoIPConfig at startup, like the database itself.
	countryHeaderOn bool
	forwardedSet    = []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}

	// resolveCountry is geoCountry, swappable so tests need no .mmdb fixture.
	resolveCountry = geoCountry

	// redisBased is true once Redis answered; the Redis watcher flips it after a late start.
	redisBased       atomic.Bool
	stopChan         = make(chan struct{})
	reloaded         = false
	webAddress       = "[::]:8080"
	webSecureAddress = "[::]:8443"
	logger           = logger2.Default()
	certManager      *certmanager.CertManager
	cachedDialer     = dns.NewCachedDialer(defaultDNSCacheTTL)
	dnsCacheOnce     sync.Once
	shutdownChan     = make(chan os.Signal, 1)
	processStartTime = time.Now()
	// metricsStopChan, not shutdownChan: the uptime tracker must not be a second
	// receiver on the channel os/signal delivers to.
	metricsStopChan    = make(chan struct{})
	prometheusMetrics  = metrics.NewPrometheusMetrics(processStartTime, metricsStopChan)
	debugMode          = false
	buildInMiddlewares = []string{
		string(AccessMiddleware),
		string(BasicAuthMiddleware),
		string(BasicAuth),
		string(JWTAuthMiddleware),
		string(JWTAuth),
		string(LDAPAuthMiddleware),
		string(LDAPAuth),
		string(OIDC),
		string(accessPolicy),
		string(addPrefix),
		string(rateLimit),
		string(redirectRegex),
		string(rewriteRegex),
		string(stripQuery),
		string(forwardAuth),
		string(httpCache),
		string(redirect),
		string(redirectScheme),
		string(redirectHost),
		string(bodyLimit),
		string(userAgentBlock),
		string(accessLog),
		string(responseHeaders),
		string(requestHeaders),
		string(errorInterceptor),
		string(geoBlock),
		string(compress),
	}
)
