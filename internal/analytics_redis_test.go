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
	"errors"
	"testing"
	"time"

	"github.com/jkaninda/goma-gateway/internal/middlewares"
	"github.com/redis/go-redis/v9"
)

// withRedisState sets the Redis globals initAnalytics reads and restores them,
// along with the analytics emitter, after the test.
func withRedisState(t *testing.T, client *redis.Client, based bool) {
	t.Helper()
	prevClient, prevBased, prevAnalytics := middlewares.RedisClient, redisBased.Load(), analytics
	middlewares.RedisClient, analytics = client, nil
	redisBased.Store(based)
	t.Cleanup(func() {
		middlewares.RedisClient, analytics = prevClient, prevAnalytics
		redisBased.Store(prevBased)
	})
}

// Redis that was unreachable at startup must not disable analytics for the life
// of the process: the emitter starts anyway and the client reconnects later.
func TestInitAnalyticsStartsWhenRedisUnreachableAtStartup(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = client.Close() })
	withRedisState(t, client, false)

	initAnalytics(AnalyticsConfig{Enabled: true})
	if analytics == nil {
		t.Fatal("analytics disabled because Redis was unreachable at startup; it should start and reconnect")
	}
}

// Without any Redis client there is no transport, so analytics stays off.
func TestInitAnalyticsDisabledWithoutRedisClient(t *testing.T) {
	withRedisState(t, nil, false)

	initAnalytics(AnalyticsConfig{Enabled: true})
	if analytics != nil {
		t.Fatal("analytics started with no Redis client configured")
	}
}

// A full buffer drops the event without blocking, and counts it.
func TestEmitCountsBufferFullDrops(t *testing.T) {
	drops := map[string]int{}
	a := &analyticsEmitter{
		ch:      make(chan *AnalyticsEvent, 1),
		dropped: func(reason string, n int) { drops[reason] += n },
	}
	a.emit(&AnalyticsEvent{})
	a.emit(&AnalyticsEvent{})
	a.emit(&AnalyticsEvent{})
	if drops[dropBufferFull] != 2 {
		t.Errorf("buffer_full drops = %d, want 2", drops[dropBufferFull])
	}
}

// Failed flushes are counted as redis_error drops, and a run of failures is
// tracked until the first successful flush resets it.
func TestFlushResultCountsFailuresAndRecovers(t *testing.T) {
	drops := map[string]int{}
	a := &analyticsEmitter{
		stream:  "goma:analytics",
		dropped: func(reason string, n int) { drops[reason] += n },
	}
	start := time.Now()
	boom := errors.New("dial tcp: connection refused")

	a.flushResult(boom, 10, start)
	if !a.failing || !a.lastErrLog.Equal(start) {
		t.Fatalf("first failure not recorded/logged: failing=%v lastErrLog=%v", a.failing, a.lastErrLog)
	}
	a.flushResult(boom, 5, start.Add(time.Second))
	if !a.lastErrLog.Equal(start) {
		t.Error("a second failure within the interval was logged again; it should be throttled")
	}
	a.flushResult(boom, 1, start.Add(analyticsErrorLogInterval+time.Second))
	if a.lastErrLog.Equal(start) {
		t.Error("a failure after the interval was not logged")
	}
	if a.failedCount != 16 || drops[dropRedisError] != 16 {
		t.Errorf("failedCount=%d redis_error drops=%d, want 16 and 16", a.failedCount, drops[dropRedisError])
	}

	a.flushResult(nil, 3, start.Add(2*analyticsErrorLogInterval))
	if a.failing || a.failedCount != 0 {
		t.Errorf("success did not reset the failure run: failing=%v failedCount=%d", a.failing, a.failedCount)
	}
	if drops[dropRedisError] != 16 {
		t.Errorf("a successful flush counted drops: %d", drops[dropRedisError])
	}
}
