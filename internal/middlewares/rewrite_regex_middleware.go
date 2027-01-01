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
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// tokenRegex matches {{goma.<source>.<name>}} placeholders in a rewrite
// replacement, capturing the source ("headers" or "query") and the name.
var tokenRegex = regexp.MustCompile(`\{\{\s*goma\.(headers|query)\.([A-Za-z0-9_-]+)\s*\}\}`)

type RewriteRegex struct {
	Pattern     string
	Replacement string

	compileOnce sync.Once
	compiled    *regexp.Regexp
}

// regex returns the compiled pattern, compiling it on first use rather than on
// every request. A pattern that does not compile disables the rewrite instead
// of panicking mid-request.
func (regex *RewriteRegex) regex() *regexp.Regexp {
	regex.compileOnce.Do(func() {
		compiled, err := regexp.Compile(regex.Pattern)
		if err != nil {
			logger.Error("Invalid rewriteRegex pattern, requests are passed through unchanged",
				"pattern", regex.Pattern, "error", err)
			return
		}
		regex.compiled = compiled
	})
	return regex.compiled
}

// RewriteRegexMiddleware updates the path of a request before forwarding it.
func (regex *RewriteRegex) RewriteRegexMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		re := regex.regex()
		if re == nil {
			next.ServeHTTP(w, r)
			return
		}

		originalURL := r.URL.Path

		// Rewrite the path (resolves regex group refs like $1)
		rewrittenURL := re.ReplaceAllString(originalURL, regex.Replacement)

		// Expand {{goma.headers.<Name>}} and {{goma.query.<Name>}} placeholders
		// from the incoming request (done after the regex replace so a value
		// containing $1 is not treated as a group reference).
		rewrittenURL, rawURL, ok := injectTokens(rewrittenURL, r.Header, r.URL.Query())

		// Ingress canonicalization has already run, so nothing downstream would catch these.
		if !ok || hasDotSegment(rewrittenURL) {
			logger.Warn("Rejected request whose rewritten path contains a dot segment or a token value with a path separator",
				"from", originalURL, "client_ip", RealIP(r))
			RespondWithError(w, r, http.StatusBadRequest, fmt.Sprintf("%d %s", http.StatusBadRequest, http.StatusText(http.StatusBadRequest)), nil, getContentType(r))
			return
		}

		r.URL.Path = rewrittenURL

		r.URL.RawPath = rawURL

		logger.Debug("Rewriting URL", "from", originalURL, "to", rewrittenURL)
		next.ServeHTTP(w, r)
	})
}

// injectTokens expands the placeholders in s into a decoded and an escaped path, and reports false if a value contains a path separator.
func injectTokens(s string, headers http.Header, query url.Values) (decoded, escaped string, ok bool) {
	matches := tokenRegex.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s, s, true
	}

	var path, raw strings.Builder
	writeLiteral := func(literal string) {
		path.WriteString(literal)
		raw.WriteString((&url.URL{Path: literal, RawPath: literal}).EscapedPath())
	}

	last := 0
	for _, m := range matches {
		writeLiteral(s[last:m[0]])
		last = m[1]

		source, name := s[m[2]:m[3]], s[m[4]:m[5]]
		var value string
		switch source {
		case "headers":
			value = headers.Get(name)
		case "query":
			value = query.Get(name)
		}
		// Upstreams commonly decode %2F and %5C back into separators, so escaping is not enough.
		if strings.ContainsAny(value, `/\`) {
			return "", "", false
		}
		path.WriteString(value)
		raw.WriteString(url.PathEscape(value))
	}
	writeLiteral(s[last:])
	return path.String(), raw.String(), true
}

// hasDotSegment reports whether p has a "." or ".." segment, ignoring path parameters as Servlet containers do.
func hasDotSegment(p string) bool {
	for segment := range strings.SplitSeq(p, "/") {
		name, _, _ := strings.Cut(segment, ";")
		if name == "." || name == ".." {
			return true
		}
	}
	return false
}
