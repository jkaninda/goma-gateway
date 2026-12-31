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
	"fmt"
	"testing"

	"github.com/jkaninda/encryptor"
)

const testPassphrase = "test-passphrase"

func TestDecryptConfigMiddlewareAndTLS(t *testing.T) {
	t.Setenv(EncryptionKeyEnv, testPassphrase)

	ruleYAML := "realm: Restricted\nusers:\n  - admin:secret\n"
	encRule, err := encryptor.EncryptString([]byte(ruleYAML), testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	encCert, err := encryptor.EncryptString([]byte("CERT-PEM"), testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	encKey, err := encryptor.EncryptString([]byte("KEY-PEM"), testPassphrase)
	if err != nil {
		t.Fatal(err)
	}

	g := &Goma{
		gateway: &Gateway{
			TLS: TlsCertificates{Default: TLS{Cert: encCert, Key: encKey}},
		},
		dynamicRoutes: []Route{
			{Name: "r1", TLS: TlsCertificate{Certificate: TLS{Cert: encCert, Key: encKey}}},
		},
		dynamicMiddlewares: []Middleware{
			{Name: "auth", Type: BasicAuth, Rule: encRule},
			{Name: "plain", Type: "rateLimit", Rule: map[string]interface{}{"unit": "minute"}},
		},
	}

	if err := g.decryptConfig(); err != nil {
		t.Fatalf("decryptConfig: %v", err)
	}

	// Gateway + route TLS decrypted in place.
	if g.gateway.TLS.Default.Cert != "CERT-PEM" || g.gateway.TLS.Default.Key != "KEY-PEM" {
		t.Fatalf("gateway TLS not decrypted: %+v", g.gateway.TLS.Default)
	}
	if g.dynamicRoutes[0].TLS.Certificate.Cert != "CERT-PEM" {
		t.Fatalf("route TLS not decrypted: %+v", g.dynamicRoutes[0].TLS.Certificate)
	}

	// Encrypted basic-auth rule decoded into the typed structure.
	rule, ok := g.dynamicMiddlewares[0].Rule.(BasicRuleMiddleware)
	if !ok {
		t.Fatalf("expected BasicRuleMiddleware, got %T", g.dynamicMiddlewares[0].Rule)
	}
	if rule.Realm != "Restricted" || len(rule.Users) != 1 {
		t.Fatalf("unexpected decoded rule: %+v", rule)
	}

	// Plain (unencrypted) rule untouched.
	if _, ok := g.dynamicMiddlewares[1].Rule.(map[string]interface{}); !ok {
		t.Fatalf("plain rule should be untouched, got %T", g.dynamicMiddlewares[1].Rule)
	}
}

func TestDecryptConfigMissingPassphrase(t *testing.T) {
	t.Setenv(EncryptionKeyEnv, "")

	enc, err := encryptor.EncryptString([]byte("data"), testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	g := &Goma{
		gateway:       &Gateway{},
		dynamicRoutes: []Route{{Name: "r1", TLS: TlsCertificate{Certificate: TLS{Cert: enc}}}},
	}
	if err := g.decryptConfig(); err == nil {
		t.Fatal("expected error when encrypted value present but passphrase unset")
	}
}

func TestDecryptValuePlaintextPassthrough(t *testing.T) {
	t.Setenv(EncryptionKeyEnv, testPassphrase)
	got, err := (&decryptCache{}).decrypt("plain-text")
	if err != nil {
		t.Fatal(err)
	}
	if got != "plain-text" {
		t.Fatalf("expected passthrough, got %q", got)
	}
}

func encryptForTest(t *testing.T, plain string) string {
	t.Helper()
	enc, err := encryptor.EncryptString([]byte(plain), testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func TestDecryptConfigReusesAndForgetsValues(t *testing.T) {
	t.Setenv(EncryptionKeyEnv, testPassphrase)
	kept, removed, added := encryptForTest(t, "limit: 1"), encryptForTest(t, "limit: 2"), encryptForTest(t, "limit: 3")

	g := &Goma{gateway: &Gateway{}}
	load := func(rules ...string) {
		t.Helper()
		g.dynamicMiddlewares = nil
		for i, r := range rules {
			g.dynamicMiddlewares = append(g.dynamicMiddlewares, Middleware{Name: fmt.Sprintf("m%d", i), Type: "rateLimit", Rule: r})
		}
		if err := g.decryptConfig(); err != nil {
			t.Fatalf("decryptConfig: %v", err)
		}
	}

	load(kept, removed)
	// A marker in the cache proves the second load reads it instead of decrypting again.
	g.decrypted.values[kept] = "limit: 99"
	load(kept, added)

	if got := fmt.Sprint(g.dynamicMiddlewares[0].Rule); got != "map[limit:99]" {
		t.Errorf("unchanged value was decrypted again: %s", got)
	}
	if got := fmt.Sprint(g.dynamicMiddlewares[1].Rule); got != "map[limit:3]" {
		t.Errorf("new value = %s, want map[limit:3]", got)
	}
	if _, ok := g.decrypted.values[removed]; ok || len(g.decrypted.values) != 2 {
		t.Errorf("removed value still cached (%d entries)", len(g.decrypted.values))
	}
}

func TestDecryptConfigFailedLoadKeepsCache(t *testing.T) {
	t.Setenv(EncryptionKeyEnv, testPassphrase)
	good := encryptForTest(t, "limit: 1")
	bad, err := encryptor.EncryptString([]byte("limit: 2"), "another-passphrase")
	if err != nil {
		t.Fatal(err)
	}

	g := &Goma{gateway: &Gateway{}, dynamicMiddlewares: []Middleware{{Name: "a", Type: "rateLimit", Rule: good}}}
	if err := g.decryptConfig(); err != nil {
		t.Fatal(err)
	}
	g.dynamicMiddlewares = []Middleware{{Name: "b", Type: "rateLimit", Rule: bad}}
	if err := g.decryptConfig(); err == nil {
		t.Fatal("expected an error for a value encrypted with another passphrase")
	}
	if _, ok := g.decrypted.values[good]; !ok {
		t.Error("a failed load dropped the values of the running configuration")
	}
}

// Rules are decoded per load, so mutating one must not leak into the next.
func TestDecryptConfigDoesNotShareDecodedRules(t *testing.T) {
	t.Setenv(EncryptionKeyEnv, testPassphrase)
	enc := encryptForTest(t, "limit: 1")
	g := &Goma{gateway: &Gateway{}}
	for range 2 {
		g.dynamicMiddlewares = []Middleware{{Name: "a", Type: "rateLimit", Rule: enc}}
		if err := g.decryptConfig(); err != nil {
			t.Fatal(err)
		}
		rule := g.dynamicMiddlewares[0].Rule.(map[string]interface{})
		if rule["limit"] != 1 {
			t.Fatalf("limit = %v, want 1", rule["limit"])
		}
		rule["limit"] = 500
	}
}
