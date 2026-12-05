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
 */

package internal

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// countingWriter measures what reaches the client: body bytes written, and for a hijacked
// (WebSocket) connection every byte in both directions.
type countingWriter struct {
	http.ResponseWriter
	out     atomic.Int64
	in      atomic.Int64
	status  int
	started time.Time
}

func (cw *countingWriter) start(code int) {
	if cw.status == 0 {
		cw.status = code
		cw.started = time.Now()
	}
}

func (cw *countingWriter) WriteHeader(code int) {
	// 1xx informational responses (103 Early Hints) precede the real one.
	if code >= 200 {
		cw.start(code)
	}
	cw.ResponseWriter.WriteHeader(code)
}

func (cw *countingWriter) Write(b []byte) (int, error) {
	cw.start(http.StatusOK)
	n, err := cw.ResponseWriter.Write(b)
	cw.out.Add(int64(n))
	return n, err
}

func (cw *countingWriter) FlushError() error {
	return http.NewResponseController(cw.ResponseWriter).Flush()
}

func (cw *countingWriter) Flush() { _ = cw.FlushError() }

func (cw *countingWriter) Unwrap() http.ResponseWriter { return cw.ResponseWriter }

func (cw *countingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(cw.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	cw.start(http.StatusSwitchingProtocols)
	if err := brw.Flush(); err != nil {
		return nil, nil, err
	}
	cc := &countingConn{Conn: conn, cw: cw}
	// The returned writer must go through cc, or the 101 handshake bypasses the count.
	return cc, bufio.NewReadWriter(brw.Reader, bufio.NewWriter(cc)), nil
}

// status is what the client was answered with; 200 when the handler wrote nothing at all.
func (cw *countingWriter) statusCode() int {
	if cw.status == 0 {
		return http.StatusOK
	}
	return cw.status
}

// sinceStart is how long the response took to begin, the latency that matters for a stream.
func (cw *countingWriter) sinceStart(from time.Time) time.Duration {
	if cw.started.IsZero() {
		return time.Since(from)
	}
	return cw.started.Sub(from)
}

type countingConn struct {
	net.Conn
	cw *countingWriter
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.cw.in.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.cw.out.Add(int64(n))
	return n, err
}

// countingBody measures a request body as it is read, since a chunked upload has no Content-Length.
type countingBody struct {
	io.ReadCloser
	n atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

// countRequestBody returns nil when the request has no body to count.
func countRequestBody(r *http.Request) *countingBody {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	b := &countingBody{ReadCloser: r.Body}
	r.Body = b
	return b
}

func requestBytes(r *http.Request, body *countingBody) int64 {
	n := max(r.ContentLength, 0)
	if body != nil {
		n = max(n, body.n.Load())
	}
	return n
}
