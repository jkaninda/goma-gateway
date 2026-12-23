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

package metrics

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Prometheus label names, shared by every metric declared here so a label is
// spelled one way and renaming one is a single edit.
const (
	labelName     = "name"
	labelMethod   = "method"
	labelStatus   = "status"
	labelCountry  = "country"
	labelBackend  = "backend"
	labelEncoding = "encoding"
	labelReason   = "reason"
)

// PrometheusMetrics defines all Prometheus metrics tracked by the gateway.
type PrometheusMetrics struct {
	// Total number of requests handled by the gateway, labeled by route name and method.
	GatewayTotalRequests *prometheus.CounterVec

	// Uptime of the gateway application, in seconds since startup.
	GatewayUptime prometheus.Gauge

	// Current number of active routes registered in the gateway.
	GatewayRoutesCount prometheus.Gauge

	// Current number of middlewares registered in the gateway.
	GatewayMiddlewaresCount prometheus.Gauge

	// Number of real-time active visitors connected to the gateway.
	GatewayRealTimeVisitorsCount prometheus.Gauge

	// Total number of errors intercepted by the gateway,
	// labeled by route name and HTTP status code.
	GatewayTotalErrorsIntercepted *prometheus.CounterVec

	// Duration of HTTP requests handled by the gateway in seconds,
	// labeled by route name and method.
	GatewayRequestDuration *prometheus.HistogramVec

	// Total number of HTTP responses sent by the gateway,
	// labeled by status code, route name, and method.
	GatewayResponseStatus *prometheus.CounterVec

	// Total request/response body bytes, labeled by route name and method (bandwidth).
	GatewayRequestBytes  *prometheus.CounterVec
	GatewayResponseBytes *prometheus.CounterVec

	// Duration spent in the upstream/backend (excludes gateway pre/post work), by route.
	// Lets a consumer separate "my app is slow" from "the gateway is slow".
	GatewayUpstreamDuration *prometheus.HistogramVec

	// Requests by route name and client country (ISO code, from GeoIP). Country is
	// bounded (~250 values), so it is safe as a label — unlike per-path. Only
	// recorded when a country is resolved (a GeoIP database is configured).
	GatewayRequestsByCountry *prometheus.CounterVec
	// GatewayGeoBlockDenied counts requests denied by a geoBlock middleware,
	// labeled by middleware name and the client country (ISO code).
	GatewayGeoBlockDenied *prometheus.CounterVec
	// GatewayBackendEjections counts backends taken out of rotation by the
	// passive health check, labeled by backend endpoint.
	GatewayBackendEjections *prometheus.CounterVec

	// Response body bytes before and after gateway compression, by route and
	// coding. bytes_out / bytes_in is the compression ratio.
	GatewayCompressionBytesIn  *prometheus.CounterVec
	GatewayCompressionBytesOut *prometheus.CounterVec

	// Responses the compress middleware sent uncompressed, by route and reason
	// (client_identity, content_type, too_small, already_encoded, ...).
	GatewayCompressionSkipped *prometheus.CounterVec

	// Analytics events that never reached the Redis stream, by reason
	// (buffer_full, redis_error, marshal_error).
	GatewayAnalyticsEventsDropped *prometheus.CounterVec

	// 1 when the configured Redis answers its health ping, 0 when it does not.
	// Not registered here: RegisterRedisUp exports it only when Redis is configured.
	GatewayRedisUp prometheus.Gauge
	redisUpOnce    sync.Once
}

// NewPrometheusMetrics initializes and registers all Prometheus metrics for the
// gateway.
func NewPrometheusMetrics(startTime time.Time, stop <-chan struct{}) *PrometheusMetrics {
	pm := &PrometheusMetrics{
		GatewayUptime: promauto.NewGauge(prometheus.GaugeOpts{
			Name: "gateway_uptime_seconds",
			Help: "Uptime of the gateway application in seconds since startup",
		}),
		GatewayRoutesCount: promauto.NewGauge(prometheus.GaugeOpts{
			Name: "gateway_routes_count",
			Help: "Current number of registered routes in the gateway",
		}),
		GatewayMiddlewaresCount: promauto.NewGauge(prometheus.GaugeOpts{
			Name: "gateway_middlewares_count",
			Help: "Current number of registered middlewares in the gateway",
		}),
		GatewayRealTimeVisitorsCount: promauto.NewGauge(prometheus.GaugeOpts{
			Name: "gateway_realtime_visitors_count",
			Help: "Number of currently connected real-time active visitors",
		}),
		GatewayTotalRequests: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_requests_total",
				Help: "Total number of requests processed by the gateway",
			},
			[]string{labelName, labelMethod},
		),
		GatewayResponseStatus: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_response_status_total",
				Help: "Total number of HTTP responses sent, labeled by status code, route name, and method",
			},
			[]string{labelStatus, labelName, labelMethod},
		),
		GatewayRequestDuration: promauto.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "gateway_request_duration_seconds",
				Help:    "Histogram of request durations in seconds",
				Buckets: prometheus.DefBuckets,
			},
			[]string{labelName, labelMethod},
		),
		GatewayTotalErrorsIntercepted: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_total_errors_intercepted",
				Help: "Total number of errors intercepted, labeled by route name and status code",
			},
			[]string{labelName, labelStatus},
		),
		GatewayRequestBytes: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_request_bytes_total",
				Help: "Total request body bytes received, labeled by route name and method",
			},
			[]string{labelName, labelMethod},
		),
		GatewayResponseBytes: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_response_bytes_total",
				Help: "Total response body bytes sent, labeled by route name and method",
			},
			[]string{labelName, labelMethod},
		),
		GatewayUpstreamDuration: promauto.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "gateway_upstream_duration_seconds",
				Help:    "Histogram of upstream/backend response durations in seconds",
				Buckets: prometheus.DefBuckets,
			},
			[]string{labelName},
		),
		GatewayRequestsByCountry: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_requests_by_country_total",
				Help: "Total requests labeled by route name and client country (ISO code, from GeoIP)",
			},
			[]string{labelName, labelCountry},
		),
		GatewayGeoBlockDenied: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_geoblock_denied_total",
				Help: "Total requests denied by a geoBlock middleware, labeled by middleware name and country",
			},
			[]string{labelName, labelCountry},
		),
		GatewayBackendEjections: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_backend_ejections_total",
				Help: "Total times a backend was taken out of rotation by the passive health check, labeled by backend endpoint",
			},
			[]string{labelBackend},
		),
		GatewayCompressionBytesIn: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_compression_bytes_in_total",
				Help: "Response body bytes handed to the compressor, labeled by route name and content coding",
			},
			[]string{labelName, labelEncoding},
		),
		GatewayCompressionBytesOut: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_compression_bytes_out_total",
				Help: "Compressed response body bytes sent, labeled by route name and content coding",
			},
			[]string{labelName, labelEncoding},
		),
		GatewayCompressionSkipped: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_compression_skipped_total",
				Help: "Responses sent uncompressed by the compress middleware, labeled by route name and reason",
			},
			[]string{labelName, labelReason},
		),
		GatewayAnalyticsEventsDropped: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_analytics_events_dropped_total",
				Help: "Analytics events that were not written to the Redis stream, labeled by reason",
			},
			[]string{labelReason},
		),
		GatewayRedisUp: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gateway_redis_up",
			Help: "Whether the configured Redis answers health pings (1) or not (0); absent when Redis is not configured",
		}),
	}

	// Start background goroutine to track uptime until the stop signal is received.
	go pm.trackUptime(startTime, stop)

	return pm
}

// RegisterRedisUp exports gateway_redis_up. Safe to call more than once.
func (pm *PrometheusMetrics) RegisterRedisUp() {
	pm.redisUpOnce.Do(func() { prometheus.MustRegister(pm.GatewayRedisUp) })
}

// Continuously updates the uptime gauge
func (pm *PrometheusMetrics) trackUptime(startTime time.Time, stop <-chan struct{}) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			pm.GatewayUptime.Set(time.Since(startTime).Seconds())
		case <-stop:
			return
		}
	}
}
