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
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	mrand "math/rand"
	"net/url"
	"sync"
	"time"

	"github.com/jkaninda/goma-gateway/internal/middlewares"
	"github.com/redis/go-redis/v9"
)

// AnalyticsEvent is one request, emitted to Miabi for web-analytics rollups.
// It carries NO raw client IP: only a daily-salted visitor id
// and, optionally, a country resolved at the edge.
type AnalyticsEvent struct {
	Ts           int64  `json:"ts"` // unix millis
	Gateway      string `json:"gw,omitempty"`
	Route        string `json:"name"`
	Host         string `json:"host"`
	Method       string `json:"method"`
	Status       int    `json:"status"`
	Path         string `json:"path,omitempty"`
	PathTemplate string `json:"path_template,omitempty"`
	ReqBytes     int64  `json:"req_bytes"`
	RespBytes    int64  `json:"resp_bytes"`
	DurationMs   int64  `json:"duration_ms"`
	UpstreamMs   int64  `json:"upstream_ms"`
	VID          string `json:"vid"`               // daily-salted hash(IP+UA) — NOT the IP
	Country      string `json:"country,omitempty"` // optional GeoIP; "" when no DB wired
	UA           string `json:"ua,omitempty"`      // raw UA; Miabi parses family/os/device/bot
	RefererHost  string `json:"referer_host,omitempty"`
	// Backend is the endpoint a multi-backend route sent the request to, so a canary's
	// share and errors can be told from the stable release's. Empty for a single backend.
	Backend string `json:"backend,omitempty"`
}

// analyticsEmitter is a non-blocking Redis-Stream writer. It never blocks or
// fails a request: emit drops on a full buffer, and a background goroutine
// pipelines XADDs with an approximate MAXLEN cap so a lagging consumer can't
// grow Redis unbounded.
type analyticsEmitter struct {
	stream    string
	maxLen    int64
	sample    float64
	gatewayID string
	ch        chan *AnalyticsEvent
	client    *redis.Client
	// dropped counts events lost by reason; nil in tests that don't care.
	dropped func(reason string, n int)
	// failing tracks a run of failed flushes so errors are logged at most once
	// per analyticsErrorLogInterval and recovery is logged once.
	failing     bool
	failedSince time.Time
	lastErrLog  time.Time
	failedCount int
	stop        chan struct{}
	done        chan struct{}
	stopOnce    sync.Once
}

// analyticsWriteTimeout bounds one batch write; a variable so tests can shorten it.
var analyticsWriteTimeout = analyticsWriteTimeoutDefault

// analytics is the package-global emitter, nil unless initAnalytics enabled it.
var analytics *analyticsEmitter

// Analytics defaults, shared by the config accessors so the yaml and env paths
// can never drift apart on what "unset" means.
const (
	defaultAnalyticsStream = "goma:analytics"
	defaultAnalyticsMaxLen = int64(1_000_000)
	// analyticsErrorLogInterval bounds how often a failing stream is logged.
	analyticsErrorLogInterval = time.Minute
	// analyticsWriteTimeoutDefault bounds one batch write, so a hung Redis can't stall the sender.
	analyticsWriteTimeoutDefault = 2 * time.Second
	// analyticsCloseTimeout bounds the final write at shutdown.
	analyticsCloseTimeout = 3 * time.Second
	analyticsBatchSize    = 256
	// Drop reasons, the values of gateway_analytics_events_dropped_total{reason}.
	dropBufferFull   = "buffer_full"
	dropRedisError   = "redis_error"
	dropMarshalError = "marshal_error"
)

// initAnalytics wires the emitter from the gateway's `analytics` configuration,
// with the GOMA_ANALYTICS_* environment variables overriding it field by field
// (see AnalyticsConfig). No-op unless enabled AND Redis is configured (the
// transport). Call it at boot after initRedis.
//
// GeoIP is initialized separately (see initGeoIP): the geoBlock middleware reads
// the same database and must work with analytics off.
func initAnalytics(cfg AnalyticsConfig) {
	if !cfg.analyticsEnabled() {
		return
	}
	// Only a missing client disables analytics. A client whose startup ping
	// failed is kept: go-redis reconnects on each command, so events start
	// flowing as soon as Redis is reachable instead of never.
	if middlewares.RedisClient == nil {
		logger.Warn("Analytics enabled but Redis is not configured; analytics disabled")
		return
	}
	if !redisBased.Load() {
		logger.Warn("Analytics enabled but Redis is not reachable yet; events will be sent once it is")
	}
	analytics = &analyticsEmitter{
		stream:    cfg.streamName(),
		maxLen:    cfg.streamMaxLen(),
		sample:    cfg.sampleRate(),
		gatewayID: cfg.gatewayIdentifier(),
		client:    middlewares.RedisClient,
		ch:        make(chan *AnalyticsEvent, 8192),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
		dropped: func(reason string, n int) {
			prometheusMetrics.GatewayAnalyticsEventsDropped.WithLabelValues(reason).Add(float64(n))
		},
	}
	go analytics.run()
	go analytics.reportGeoIPLoop()
	logger.Info("Goma analytics enabled",
		"stream", analytics.stream, "sample", analytics.sample, "maxLen", analytics.maxLen)
}

// sampled decides (cheaply, before the event is built) whether to record this one.
func (a *analyticsEmitter) sampled() bool {
	if a.sample <= 0 || a.sample >= 1 {
		return true
	}
	return mrand.Float64() < a.sample
}

// emit is non-blocking: a full buffer drops the event. Analytics must never add
// latency or backpressure to the request path.
func (a *analyticsEmitter) emit(e *AnalyticsEvent) {
	select {
	case a.ch <- e:
	default:
		a.drop(dropBufferFull, 1)
	}
}

func (a *analyticsEmitter) drop(reason string, n int) {
	if a.dropped != nil && n > 0 {
		a.dropped(reason, n)
	}
}

// flushResult records the outcome of one flush: failures are logged at most
// once per interval (a down Redis would otherwise log four times a second),
// and the first success after a failure run is logged once with its total.
func (a *analyticsEmitter) flushResult(err error, n int, now time.Time) {
	if err == nil {
		if a.failing {
			logger.Info("Analytics stream writes recovered",
				"stream", a.stream, "droppedEvents", a.failedCount, "downtime", now.Sub(a.failedSince).Round(time.Second))
			a.failing, a.failedCount = false, 0
		}
		return
	}
	a.drop(dropRedisError, n)
	if !a.failing {
		a.failing, a.failedSince, a.failedCount = true, now, 0
		a.lastErrLog = time.Time{}
	}
	a.failedCount += n
	if now.Sub(a.lastErrLog) >= analyticsErrorLogInterval {
		logger.Error("Failed to write analytics events to Redis",
			"stream", a.stream, "error", err, "droppedEvents", a.failedCount)
		a.lastErrLog = now
	}
}

// run batches events and pipelines XADDs with an approximate MAXLEN cap. Errors
// never reach a user request: they are counted and logged (see flushResult).
// On stop it writes whatever is still buffered, then returns.
func (a *analyticsEmitter) run() {
	defer close(a.done)
	batch := make([]*AnalyticsEvent, 0, analyticsBatchSize)
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case e := <-a.ch:
			batch = append(batch, e)
			if len(batch) >= analyticsBatchSize {
				batch = a.flush(batch)
			}
		case <-t.C:
			batch = a.flush(batch)
		case <-a.stop:
			for drained := false; !drained; {
				select {
				case e := <-a.ch:
					batch = append(batch, e)
					if len(batch) >= analyticsBatchSize {
						batch = a.flush(batch)
					}
				default:
					drained = true
				}
			}
			a.flush(batch)
			return
		}
	}
}

// flush writes one batch in a single pipeline and returns the emptied batch.
func (a *analyticsEmitter) flush(batch []*AnalyticsEvent) []*AnalyticsEvent {
	if len(batch) == 0 {
		return batch
	}
	ctx, cancel := context.WithTimeout(context.Background(), analyticsWriteTimeout)
	defer cancel()
	pipe := a.client.Pipeline()
	queued := 0
	for _, e := range batch {
		b, err := json.Marshal(e)
		if err != nil {
			a.drop(dropMarshalError, 1)
			continue
		}
		queued++
		pipe.XAdd(ctx, &redis.XAddArgs{
			Stream: a.stream,
			MaxLen: a.maxLen,
			Approx: true,
			Values: map[string]any{"e": b},
		})
	}
	if queued > 0 {
		_, err := pipe.Exec(ctx)
		a.flushResult(err, queued, time.Now())
	}
	return batch[:0]
}

// closeAnalytics stops the emitter after it writes what is still buffered,
// waiting at most timeout. Safe to call when analytics is off.
func closeAnalytics(timeout time.Duration) {
	a := analytics
	if a == nil || a.stop == nil {
		return
	}
	a.stopOnce.Do(func() { close(a.stop) })
	select {
	case <-a.done:
	case <-time.After(timeout):
		logger.Warn("Timed out writing the last analytics events at shutdown")
	}
}

var (
	saltMu         sync.Mutex
	saltDay        string
	saltVal        string
	saltShared     bool // saltVal is the day's salt read from Redis
	saltRetryAt    time.Time
	saltRefreshing bool
)

// saltRetryInterval is how often a gateway holding a local fallback salt asks
// Redis for the shared one again.
const saltRetryInterval = 30 * time.Second

// dailySalt returns a salt that is stable for the UTC day and shared across all
// gateways (SETNX into Redis), so the same visitor gets the same VID on every
// edge gateway that day — correct cross-gateway unique counting — while a new
// day's salt makes VIDs unlinkable across days (no long-term tracking).
//
// If Redis can't be read, a local salt is used and Redis is retried in the
// background every saltRetryInterval until the shared salt is found, so one
// failed read doesn't split this gateway's visitor ids from the others' for
// the rest of the day.
func dailySalt() string {
	now := time.Now().UTC()
	day := now.Format("2006-01-02")
	saltMu.Lock()
	defer saltMu.Unlock()
	if saltDay == day && saltVal != "" {
		if !saltShared && !saltRefreshing && middlewares.RedisClient != nil && !now.Before(saltRetryAt) {
			saltRefreshing = true
			saltRetryAt = now.Add(saltRetryInterval)
			go refreshSharedSalt(day, saltVal)
		}
		return saltVal
	}
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	cand := hex.EncodeToString(buf)
	shared := false
	if v, ok := sharedSalt(day, cand); ok {
		cand, shared = v, true
	}
	saltDay, saltVal, saltShared = day, cand, shared
	saltRetryAt = now.Add(saltRetryInterval)
	return cand
}

// sharedSalt stores cand as the day's salt unless one exists, and returns the
// salt Redis holds. ok is false when Redis is not configured or can't be read.
func sharedSalt(day, cand string) (string, bool) {
	client := middlewares.RedisClient
	if client == nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	key := "goma:analytics:salt:" + day
	_ = client.SetNX(ctx, key, cand, 48*time.Hour).Err()
	v, err := client.Get(ctx, key).Result()
	if err != nil || v == "" {
		return "", false
	}
	return v, true
}

// refreshSharedSalt replaces a local fallback salt with the shared one once
// Redis answers. Offering the local salt keeps it if this gateway is first.
func refreshSharedSalt(day, local string) {
	v, ok := sharedSalt(day, local)
	saltMu.Lock()
	defer saltMu.Unlock()
	saltRefreshing = false
	if ok && saltDay == day {
		saltVal, saltShared = v, true
	}
}

// visitorID hashes (dailySalt, IP, UA). The raw IP never leaves this function.
func visitorID(ip, ua string) string {
	sum := sha256.Sum256([]byte(dailySalt() + "|" + ip + "|" + ua))
	return hex.EncodeToString(sum[:8])
}

// (geoCountry lives in geoip.go — it resolves the IP to a country at the edge,
// then the caller discards the IP.)

// refererHost reduces a referer to its host — a referer path/query can carry
// tokens, so only the host is emitted.
func refererHost(ref string) string {
	if ref == "" {
		return ""
	}
	if u, err := url.Parse(ref); err == nil {
		return u.Host
	}
	return ""
}
