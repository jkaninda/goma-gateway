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
	"errors"
	"net"
	"slices"
	"sync"
	"time"
)

type dnsCacheEntry struct {
	addrs     []string
	timestamp time.Time
}

type CachedDialer struct {
	net.Dialer
	cache     map[string]dnsCacheEntry
	ttl       time.Duration
	resolver  *net.Resolver
	lookup    func(ctx context.Context, host string) ([]string, error) // tests only
	cacheLock sync.Mutex
}

func NewCachedDialer(ttl time.Duration) *CachedDialer {
	return NewCachedDialerWithResolver(ttl, nil)
}

// NewCachedDialerWithResolver builds a CachedDialer using a custom DNS resolver.
//
// servers is a list of DNS server addresses (e.g. "1.1.1.1", "8.8.8.8:53").
// Entries without a port default to port 53. When servers is empty, the system
// default resolver (net.DefaultResolver) is used.
func NewCachedDialerWithResolver(ttl time.Duration, servers []string) *CachedDialer {
	return &CachedDialer{
		Dialer: net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		},
		cache:    make(map[string]dnsCacheEntry),
		ttl:      ttl,
		resolver: newResolver(servers),
	}
}

// newResolver returns a resolver that queries the provided DNS servers in order,
// or net.DefaultResolver when no servers are configured.
func newResolver(servers []string) *net.Resolver {
	if len(servers) == 0 {
		return net.DefaultResolver
	}

	// Normalize each server to host:port, defaulting to port 53.
	normalized := make([]string, 0, len(servers))
	for _, s := range servers {
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		normalized = append(normalized, s)
	}
	if len(normalized) == 0 {
		return net.DefaultResolver
	}

	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			var lastErr error
			for _, server := range normalized {
				conn, err := d.DialContext(ctx, network, server)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

// activeResolver returns the configured resolver, falling back to the system
// default for dialers built without one.
func (d *CachedDialer) activeResolver() *net.Resolver {
	if d.resolver == nil {
		return net.DefaultResolver
	}
	return d.resolver
}

func (d *CachedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}

	d.cacheLock.Lock()
	entry, cached := d.cache[host]
	d.cacheLock.Unlock()

	addrs := entry.addrs
	if !cached || time.Since(entry.timestamp) > d.ttl {
		cached = false
		if addrs, err = d.resolve(ctx, host); err != nil {
			return nil, err
		}
	}
	conn, used, err := d.dialAny(ctx, network, host, port, addrs, cached)
	if err != nil {
		d.ClearHost(host)
		return nil, err
	}
	if used != addrs[0] {
		d.prefer(host, used)
	}
	return conn, nil
}

// resolve looks host up and caches the answer.
func (d *CachedDialer) resolve(ctx context.Context, host string) ([]string, error) {
	lookup := d.lookup
	if lookup == nil {
		lookup = d.activeResolver().LookupHost
	}
	addrs, err := lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	d.cacheLock.Lock()
	defer d.cacheLock.Unlock()
	d.cache[host] = dnsCacheEntry{addrs: addrs, timestamp: time.Now()}
	return addrs, nil
}

// dialFallbackDelay is how long an address may stay silent before the next one is tried alongside it.
const dialFallbackDelay = 250 * time.Millisecond

type dialResult struct {
	conn net.Conn
	addr string
	err  error
}

// dialAny returns the first address to answer: a removed container's never refuses, it only times out.
// Cached addresses may all be gone, so the first one to stall or fail also triggers a new lookup.
func (d *CachedDialer) dialAny(ctx context.Context, network, host, port string, addrs []string, cached bool) (net.Conn, string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	defer close(done)

	results := make(chan dialResult)
	fresh := make(chan []string, 1)
	queue, tried := addrs, map[string]bool{}
	pending, resolving := 0, false

	next := func() {
		for len(queue) > 0 {
			addr := queue[0]
			queue = queue[1:]
			if tried[addr] {
				continue
			}
			tried[addr] = true
			pending++
			go func() {
				conn, err := d.Dialer.DialContext(ctx, network, net.JoinHostPort(addr, port))
				select {
				case results <- dialResult{conn, addr, err}:
				case <-done:
					if conn != nil {
						_ = conn.Close()
					}
				}
			}()
			return
		}
	}
	refresh := func() {
		if !cached {
			return
		}
		cached, resolving = false, true
		go func() {
			found, _ := d.resolve(ctx, host)
			fresh <- found
		}()
	}

	next()
	timer := time.NewTimer(dialFallbackDelay)
	defer timer.Stop()
	lastErr := errors.New("no address to dial")
	for pending > 0 || resolving {
		select {
		case <-timer.C:
			refresh()
			next()
			timer.Reset(dialFallbackDelay)
		case found := <-fresh:
			resolving = false
			if len(found) > 0 {
				queue = found
			}
			next()
		case r := <-results:
			pending--
			if r.err == nil {
				return r.conn, r.addr, nil
			}
			lastErr = r.err
			refresh()
			next()
		}
	}
	return nil, "", lastErr
}

// prefer moves the address that answered to the front, keeping the entry's age so the name is still looked up on time.
func (d *CachedDialer) prefer(host, addr string) {
	d.cacheLock.Lock()
	defer d.cacheLock.Unlock()
	entry := d.cache[host]
	i := slices.Index(entry.addrs, addr)
	if i <= 0 {
		return
	}
	addrs := slices.Delete(slices.Clone(entry.addrs), i, i+1)
	d.cache[host] = dnsCacheEntry{addrs: slices.Insert(addrs, 0, addr), timestamp: entry.timestamp}
}

func (d *CachedDialer) ClearHost(host string) {
	d.cacheLock.Lock()
	defer d.cacheLock.Unlock()
	delete(d.cache, host)
}
func (d *CachedDialer) ClearCache() {
	d.cacheLock.Lock()
	defer d.cacheLock.Unlock()
	d.cache = make(map[string]dnsCacheEntry)
}
