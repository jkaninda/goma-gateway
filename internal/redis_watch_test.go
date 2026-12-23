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
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jkaninda/goma-gateway/internal/middlewares"
	dto "github.com/prometheus/client_model/go"
	"github.com/redis/go-redis/v9"
)

// fakeRedis speaks just enough RESP for these tests: PING, SETNX, GET and XADD.
// HELLO is refused so go-redis falls back to RESP2; anything else gets OK.
type fakeRedis struct {
	addr  string
	mu    sync.Mutex
	kv    map[string]string
	xadds atomic.Int64
	l     net.Listener
}

func newFakeRedis(t *testing.T) *fakeRedis {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRedis{addr: l.Addr().String(), kv: map[string]string{}, l: l}
	t.Cleanup(func() { _ = l.Close() })
	go f.serve()
	return f
}

func (f *fakeRedis) serve() {
	for {
		c, err := f.l.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeRedis) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if !strings.HasPrefix(line, "*") {
			continue
		}
		n, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
		args := make([]string, 0, n)
		for i := 0; i < n; i++ {
			if _, err = r.ReadString('\n'); err != nil {
				return
			}
			arg, err := r.ReadString('\n')
			if err != nil {
				return
			}
			args = append(args, strings.TrimRight(arg, "\r\n"))
		}
		_, _ = c.Write([]byte(f.reply(args)))
	}
}

func bulk(s string) string { return fmt.Sprintf("$%d\r\n%s\r\n", len(s), s) }

func (f *fakeRedis) reply(args []string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch strings.ToUpper(args[0]) {
	case "HELLO":
		return "-ERR unknown command 'HELLO'\r\n"
	case "PING":
		return "+PONG\r\n"
	case "SET": // SETNX is sent as SET key value NX EX ttl
		if _, ok := f.kv[args[1]]; ok {
			return "$-1\r\n"
		}
		f.kv[args[1]] = args[2]
		return "+OK\r\n"
	case "GET":
		v, ok := f.kv[args[1]]
		if !ok {
			return "$-1\r\n"
		}
		return bulk(v)
	case "XADD":
		f.xadds.Add(1)
		return bulk("1-0")
	default:
		return "+OK\r\n"
	}
}

func (f *fakeRedis) get(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.kv[key]
}

// deadAddr returns a local address nothing listens on.
func deadAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func newTestClient(t *testing.T, addr string) *redis.Client {
	t.Helper()
	c := redis.NewClient(&redis.Options{Addr: addr, MaxRetries: -1, DialTimeout: 200 * time.Millisecond, ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func redisUpValue(t *testing.T) float64 {
	t.Helper()
	m := &dto.Metric{}
	if err := prometheusMetrics.GatewayRedisUp.Write(m); err != nil {
		t.Fatal(err)
	}
	return m.GetGauge().GetValue()
}

func resetSalt(t *testing.T) {
	t.Helper()
	saltMu.Lock()
	saltDay, saltVal, saltShared, saltRetryAt, saltRefreshing = "", "", false, time.Time{}, false
	saltMu.Unlock()
	t.Cleanup(func() {
		saltMu.Lock()
		saltDay, saltVal, saltShared, saltRetryAt, saltRefreshing = "", "", false, time.Time{}, false
		saltMu.Unlock()
	})
}

// A salt made while Redis was unreachable must be replaced by the shared one
// once Redis answers, instead of being kept for the rest of the day.
func TestDailySaltAdoptsSharedSaltAfterRedisReturns(t *testing.T) {
	resetSalt(t)
	fake := newFakeRedis(t)
	day := time.Now().UTC().Format("2006-01-02")
	const shared = "shared-salt-from-another-gateway"
	fake.kv["goma:analytics:salt:"+day] = shared

	withRedisState(t, newTestClient(t, deadAddr(t)), false)
	local := dailySalt()
	if local == shared {
		t.Fatal("got the shared salt with Redis unreachable")
	}

	middlewares.RedisClient = newTestClient(t, fake.addr)
	saltMu.Lock()
	saltRetryAt = time.Time{} // retry now instead of in 30s
	saltMu.Unlock()

	_ = dailySalt() // starts the background refresh
	deadline := time.Now().Add(3 * time.Second)
	for dailySalt() != shared {
		if time.Now().After(deadline) {
			t.Fatalf("salt never switched to the shared one; still %q", dailySalt())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// When this gateway is the first to reach Redis that day, its local salt
// becomes the shared one, so visitor ids already issued stay valid.
func TestDailySaltOffersLocalSaltWhenFirst(t *testing.T) {
	resetSalt(t)
	fake := newFakeRedis(t)
	withRedisState(t, newTestClient(t, deadAddr(t)), false)
	local := dailySalt()

	middlewares.RedisClient = newTestClient(t, fake.addr)
	saltMu.Lock()
	saltRetryAt = time.Time{}
	saltMu.Unlock()
	_ = dailySalt()

	key := "goma:analytics:salt:" + time.Now().UTC().Format("2006-01-02")
	deadline := time.Now().Add(3 * time.Second)
	for fake.get(key) != local {
		if time.Now().After(deadline) {
			t.Fatalf("Redis salt = %q, want the local salt %q", fake.get(key), local)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if dailySalt() != local {
		t.Error("salt changed although Redis adopted this gateway's salt")
	}
}

// Shutdown writes the events still buffered instead of dropping them.
func TestCloseAnalyticsWritesBufferedEvents(t *testing.T) {
	fake := newFakeRedis(t)
	withRedisState(t, newTestClient(t, fake.addr), true)
	initAnalytics(AnalyticsConfig{Enabled: true})
	if analytics == nil {
		t.Fatal("analytics not started")
	}
	for i := 0; i < 300; i++ {
		analytics.emit(&AnalyticsEvent{Route: "r"})
	}
	closeAnalytics(5 * time.Second)
	if got := fake.xadds.Load(); got != 300 {
		t.Errorf("XADDs after close = %d, want 300", got)
	}
	closeAnalytics(time.Second) // a second call must not panic
}

// A Redis that accepts connections but never answers must not stall the sender
// beyond the write timeout.
func TestAnalyticsFlushTimesOut(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var held []net.Conn // accepted and never answered
	var heldMu sync.Mutex
	t.Cleanup(func() {
		heldMu.Lock()
		defer heldMu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			heldMu.Lock()
			held = append(held, c)
			heldMu.Unlock()
		}
	}()
	prev := analyticsWriteTimeout
	analyticsWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() { analyticsWriteTimeout = prev })

	drops := map[string]int{}
	a := &analyticsEmitter{
		stream:  "goma:analytics",
		client:  redis.NewClient(&redis.Options{Addr: l.Addr().String(), MaxRetries: -1, ContextTimeoutEnabled: true}),
		dropped: func(reason string, n int) { drops[reason] += n },
	}
	t.Cleanup(func() { _ = a.client.Close() })

	start := time.Now()
	a.flush([]*AnalyticsEvent{{Route: "r"}})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("flush took %v against a silent Redis, want about the 200ms timeout", elapsed)
	}
	if drops[dropRedisError] != 1 {
		t.Errorf("redis_error drops = %d, want 1", drops[dropRedisError])
	}
}

// The watcher publishes gateway_redis_up and switches to Redis once a Redis
// that was down at startup answers.
func TestWatchRedisSwitchesToRedisWhenItComesUp(t *testing.T) {
	fake := newFakeRedis(t)
	withRedisState(t, newTestClient(t, fake.addr), false)
	prev := redisHealthInterval
	redisHealthInterval = 20 * time.Millisecond
	t.Cleanup(func() { redisHealthInterval = prev })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	g := &Goma{ctx: ctx}
	g.watchRedis()
	if got := redisUpValue(t); got != 0 {
		t.Errorf("gateway_redis_up before the first ping = %v, want 0", got)
	}

	deadline := time.Now().Add(3 * time.Second)
	for !redisBased.Load() {
		if time.Now().After(deadline) {
			t.Fatal("watchRedis never switched to Redis")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := redisUpValue(t); got != 1 {
		t.Errorf("gateway_redis_up = %v, want 1", got)
	}

	_ = fake.l.Close() // Redis goes away
	_ = middlewares.RedisClient.Close()
	deadline = time.Now().Add(3 * time.Second)
	for redisUpValue(t) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("gateway_redis_up stayed 1 after Redis went away")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
}

// UseStore moves the gauge to a new store and closes the old one.
func TestVisitorTrackerUseStore(t *testing.T) {
	old := NewMemoryStore()
	vt := NewVisitorTracker(Config{TTL: time.Minute, CleanupInterval: time.Hour, Store: old})
	t.Cleanup(func() { _ = vt.Stop() })
	next := NewMemoryStore()
	vt.UseStore(next)
	if vt.currentStore() != VisitorStore(next) {
		t.Fatal("UseStore did not replace the store")
	}
	if err := next.Touch(context.Background(), []string{"a"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, _ := vt.GetVisitorCount(context.Background()); n != 1 {
		t.Errorf("count after swap = %d, want 1 from the new store", n)
	}
}
