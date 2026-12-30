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

package dns

import (
	"context"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

// silentDialer never gets an answer from 127.0.0.2, like the address of a container that is gone.
func silentDialer(addrs ...string) *CachedDialer {
	d := NewCachedDialer(time.Minute)
	d.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
		if strings.HasPrefix(address, "127.0.0.2:") {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
	d.cache["app"] = dnsCacheEntry{addrs: addrs, timestamp: time.Now()}
	d.lookup = func(context.Context, string) ([]string, error) { return addrs, nil }
	return d
}

func listen(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func TestDialDoesNotWaitForAnAddressThatIsGone(t *testing.T) {
	port := listen(t)
	d := silentDialer("127.0.0.2", "127.0.0.1")
	for i, limit := range []time.Duration{2 * time.Second, dialFallbackDelay} {
		start := time.Now()
		conn, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort("app", port))
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		if took := time.Since(start); took >= limit {
			t.Errorf("dial %d took %s, want under %s", i+1, took, limit)
		}
	}
	if got := d.cache["app"].addrs; len(got) != 2 || got[0] != "127.0.0.1" {
		t.Errorf("cached addresses = %v, want the one that answers first", got)
	}
}

func TestDialForgetsAHostWithNoAddressLeft(t *testing.T) {
	port := listen(t)
	d := silentDialer("127.0.0.2")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := d.DialContext(ctx, "tcp", net.JoinHostPort("app", port)); err == nil {
		t.Fatal("dialed an address nothing answers on")
	}
	if _, ok := d.cache["app"]; ok {
		t.Error("the dead address is still cached")
	}
}

// The cache can predate the new container, so every address it holds may be gone.
func TestDialLooksTheNameUpAgainWhenTheCacheIsStale(t *testing.T) {
	port := listen(t)
	for name, stale := range map[string]string{"silent": "127.0.0.2", "refused": "[::1]"} {
		t.Run(name, func(t *testing.T) {
			d := silentDialer(strings.Trim(stale, "[]"))
			d.lookup = func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }
			start := time.Now()
			conn, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort("app", port))
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("took %s", took)
			}
			if got := d.cache["app"].addrs; len(got) != 1 || got[0] != "127.0.0.1" {
				t.Errorf("cached addresses = %v, want the new one", got)
			}
		})
	}
}
