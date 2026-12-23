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
	"bufio"
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// fastRetry shortens the startup backoff so the tests run in milliseconds.
func fastRetry(t *testing.T) {
	t.Helper()
	initial, maxB := redisRetryInitialBackoff, redisRetryMaxBackoff
	redisRetryInitialBackoff, redisRetryMaxBackoff = 10*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { redisRetryInitialBackoff, redisRetryMaxBackoff = initial, maxB })
}

// freeAddr returns a local address nothing is listening on yet.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// serveFakeRedis answers just enough RESP for a go-redis handshake and PING:
// HELLO is refused (so the client falls back to RESP2), PING gets PONG and
// anything else gets OK.
func serveFakeRedis(t *testing.T, l net.Listener) {
	t.Helper()
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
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
				var n int
				for _, ch := range strings.TrimSpace(line[1:]) {
					n = n*10 + int(ch-'0')
				}
				var args []string
				for i := 0; i < n; i++ {
					if _, err = r.ReadString('\n'); err != nil { // $len
						return
					}
					arg, err := r.ReadString('\n')
					if err != nil {
						return
					}
					args = append(args, strings.TrimSpace(arg))
				}
				switch strings.ToUpper(args[0]) {
				case "HELLO":
					_, _ = c.Write([]byte("-ERR unknown command 'HELLO'\r\n"))
				case "PING":
					_, _ = c.Write([]byte("+PONG\r\n"))
				default:
					_, _ = c.Write([]byte("+OK\r\n"))
				}
			}
		}(conn)
	}
}

// Redis that comes up after the gateway must still be picked up: the startup
// ping keeps retrying instead of giving up on the first refused connection.
func TestPingWithRetryWaitsForRedisToStart(t *testing.T) {
	fastRetry(t)
	addr := freeAddr(t)
	client := redis.NewClient(&redis.Options{Addr: addr, MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })

	go func() {
		time.Sleep(150 * time.Millisecond)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Errorf("listen %s: %v", addr, err)
			return
		}
		t.Cleanup(func() { _ = l.Close() })
		serveFakeRedis(t, l)
	}()

	if err := pingWithRetry(context.Background(), client, 5*time.Second); err != nil {
		t.Fatalf("pingWithRetry failed although Redis came up: %v", err)
	}
}

// With Redis never coming up, the retry gives up at the timeout and reports the error.
func TestPingWithRetryGivesUpAtTimeout(t *testing.T) {
	fastRetry(t)
	client := redis.NewClient(&redis.Options{Addr: freeAddr(t), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })

	start := time.Now()
	err := pingWithRetry(context.Background(), client, 200*time.Millisecond)
	if err == nil {
		t.Fatal("pingWithRetry succeeded with no Redis listening")
	}
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond || elapsed > 2*time.Second {
		t.Errorf("pingWithRetry returned after %v, want about the 200ms timeout", elapsed)
	}
}

// A zero timeout means one attempt and no waiting.
func TestPingWithRetryZeroTimeoutTriesOnce(t *testing.T) {
	fastRetry(t)
	client := redis.NewClient(&redis.Options{Addr: freeAddr(t), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })

	start := time.Now()
	if err := pingWithRetry(context.Background(), client, 0); err == nil {
		t.Fatal("pingWithRetry succeeded with no Redis listening")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("zero timeout waited %v, want a single attempt", elapsed)
	}
}

func TestRedisConnectTimeout(t *testing.T) {
	cases := []struct {
		env, yaml string
		want      time.Duration
	}{
		{"", "", defaultRedisConnectTimeout},
		{"", "45s", 45 * time.Second},
		{"10s", "45s", 10 * time.Second}, // env wins
		{"", "0", 0},
		{"", "soon", defaultRedisConnectTimeout}, // invalid falls back
	}
	for _, c := range cases {
		t.Setenv("GOMA_REDIS_CONNECT_TIMEOUT", c.env) // restores the original afterwards
		if c.env == "" {
			_ = os.Unsetenv("GOMA_REDIS_CONNECT_TIMEOUT")
		}
		r := &Redis{ConnectTimeout: c.yaml}
		if got := r.connectTimeout(); got != c.want {
			t.Errorf("env=%q yaml=%q: connectTimeout() = %v, want %v", c.env, c.yaml, got, c.want)
		}
	}
}
