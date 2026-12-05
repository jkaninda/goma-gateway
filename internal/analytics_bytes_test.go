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
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jkaninda/goma-gateway/internal/middlewares"
)

func nextEvent(t *testing.T) *AnalyticsEvent {
	t.Helper()
	select {
	case e := <-analytics.ch:
		return e
	case <-time.After(5 * time.Second):
		t.Fatal("no analytics event emitted")
		return nil
	}
}

func TestSSEStreamIsCountedWhenItEnds(t *testing.T) {
	captureEvents(t)
	const msg = "data: tick\n\n"
	h := (&ProxyMiddleware{Name: "r"}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for range 3 {
			time.Sleep(40 * time.Millisecond)
			_, _ = io.WriteString(w, msg)
			http.NewResponseController(w).Flush()
		}
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/stream", nil)
	req.Header.Set("Accept", "text/event-stream")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	e := nextEvent(t)
	if !e.Stream || e.Status != http.StatusOK || e.RespBytes != int64(3*len(msg)) {
		t.Fatalf("event = stream %v, status %d, %d bytes; want a 200 stream of %d bytes", e.Stream, e.Status, e.RespBytes, 3*len(msg))
	}
	if !rr.Flushed {
		t.Fatal("the stream was not flushed through the counter")
	}
	if e.DurationMs >= 40 {
		t.Fatalf("duration = %dms, want time to the response start, not the stream's lifetime", e.DurationMs)
	}
}

func TestProxiedSSEIsCountedWhenTheClientHangsUp(t *testing.T) {
	captureEvents(t)
	const msg = "data: tick\n\n"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for {
			if _, err := io.WriteString(w, msg); err != nil {
				return
			}
			http.NewResponseController(w).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}))
	t.Cleanup(backend.Close)
	pr := &ProxyRoute{name: "r", backends: Backends{{Endpoint: backend.URL}}}
	gw := httptest.NewServer((&ProxyMiddleware{Name: "r"}).Wrap(pr.ProxyHandler()))
	t.Cleanup(gw.Close)

	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/api/stream", nil)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 3*len(msg))
	if _, err := io.ReadFull(resp.Body, got); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	e := nextEvent(t)
	if !e.Stream || e.RespBytes < int64(len(got)) {
		t.Fatalf("event = stream %v, %d bytes; want a stream of at least the %d bytes read", e.Stream, e.RespBytes, len(got))
	}
}

func TestAbortedDownloadIsStillRecorded(t *testing.T) {
	captureEvents(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := make([]byte, 32<<10)
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}))
	t.Cleanup(backend.Close)
	pr := &ProxyRoute{name: "r", backends: Backends{{Endpoint: backend.URL}}}
	gw := httptest.NewServer((&ProxyMiddleware{Name: "r"}).Wrap(pr.ProxyHandler()))
	t.Cleanup(gw.Close)

	resp, err := http.Get(gw.URL + "/big.iso")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(resp.Body, make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if e := nextEvent(t); e.Stream || e.RespBytes < 64<<10 {
		t.Fatalf("event = stream %v, %d bytes; want a plain request of at least the 64 KiB read", e.Stream, e.RespBytes)
	}
}

func TestWebSocketTrafficIsCountedBothWays(t *testing.T) {
	captureEvents(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		buf := make([]byte, 5)
		if _, err := io.ReadFull(brw, buf); err == nil {
			_, _ = conn.Write(buf)
		}
		_, _ = io.Copy(io.Discard, brw)
	}))
	t.Cleanup(backend.Close)
	pr := &ProxyRoute{name: "r", backends: Backends{{Endpoint: backend.URL}}}
	gw := httptest.NewServer((&ProxyMiddleware{Name: "r"}).Wrap(pr.ProxyHandler()))
	t.Cleanup(gw.Close)

	conn, err := net.Dial("tcp", strings.TrimPrefix(gw.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: app\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("handshake: %v %v", resp, err)
	}
	_, _ = io.WriteString(conn, "hello")
	echo := make([]byte, 5)
	if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "hello" {
		t.Fatalf("echo = %q, %v", echo, err)
	}
	_ = conn.Close()

	e := nextEvent(t)
	if !e.Stream || e.Status != http.StatusSwitchingProtocols {
		t.Fatalf("event = stream %v, status %d; want a 101 stream", e.Stream, e.Status)
	}
	if e.ReqBytes != 5 {
		t.Fatalf("req bytes = %d, want the 5 sent after the upgrade", e.ReqBytes)
	}
	if min := int64(len("HTTP/1.1 101 Switching Protocols\r\n") + 5); e.RespBytes < min {
		t.Fatalf("resp bytes = %d, want the handshake and the echo (at least %d)", e.RespBytes, min)
	}
}

func TestInterceptedErrorCountsThePageSentNotTheUpstreamBody(t *testing.T) {
	captureEvents(t)
	h := (&ProxyMiddleware{Name: "r", Enabled: true, Errors: []middlewares.RouteError{{StatusCode: http.StatusBadGateway, Body: "try again later"}}}).
		Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(make([]byte, 4096))
		}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))

	if e := nextEvent(t); e.RespBytes != int64(rr.Body.Len()) || e.RespBytes == 4096 {
		t.Fatalf("resp bytes = %d, want the %d-byte error page", e.RespBytes, rr.Body.Len())
	}
}

func TestBufferedResponseIsCountedAfterItIsFlushed(t *testing.T) {
	captureEvents(t)
	h := (&ProxyMiddleware{Name: "r", Enabled: true, Errors: []middlewares.RouteError{{StatusCode: http.StatusBadGateway}}}).
		Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 1000)) }))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))

	if e := nextEvent(t); e.RespBytes != 1000 || rr.Body.Len() != 1000 {
		t.Fatalf("resp bytes = %d (client got %d), want 1000", e.RespBytes, rr.Body.Len())
	}
}

func TestChunkedUploadIsCountedAsRead(t *testing.T) {
	captureEvents(t)
	h := (&ProxyMiddleware{Name: "r"}).Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(strings.Repeat("x", 300)))
	req.ContentLength = -1
	h.ServeHTTP(httptest.NewRecorder(), req)

	if e := nextEvent(t); e.ReqBytes != 300 {
		t.Fatalf("req bytes = %d, want the 300 read from a chunked body", e.ReqBytes)
	}
}

type brokenWriter struct{ *httptest.ResponseRecorder }

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("client went away") }

func TestFailedWritesAreNotCounted(t *testing.T) {
	captureEvents(t)
	h := (&ProxyMiddleware{Name: "r"}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 2048))
	}))
	h.ServeHTTP(brokenWriter{httptest.NewRecorder()}, httptest.NewRequest(http.MethodGet, "/", nil))

	if e := nextEvent(t); e.RespBytes != 0 {
		t.Fatalf("resp bytes = %d, want 0 for a client that received nothing", e.RespBytes)
	}
}
