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
	"sync"

	"github.com/jkaninda/encryptor"
	goutils "github.com/jkaninda/go-utils"
)

// EncryptionKeyEnv is the environment variable holding the passphrase used to
// decrypt encrypted configuration fields (middleware rules and TLS material).
const EncryptionKeyEnv = "GOMA_CONFIG_ENCRYPTION_KEY"

// encryptionPassphrase returns the configured passphrase, or an empty string
// when encryption is not enabled.
func encryptionPassphrase() string {
	return goutils.Env(EncryptionKeyEnv, "")
}

type decryptCache struct {
	mu     sync.Mutex
	values map[string]string
	used   map[string]string
}

func (c *decryptCache) begin() {
	c.used = make(map[string]string, len(c.values))
}

func (c *decryptCache) commit() {
	c.values, c.used = c.used, nil
}

func (c *decryptCache) decrypt(s string) (string, error) {
	if !encryptor.IsEncrypted(s) {
		return s, nil
	}
	plain, ok := c.used[s]
	if !ok {
		plain, ok = c.values[s]
	}
	if !ok {
		pass := encryptionPassphrase()
		if pass == "" {
			return "", fmt.Errorf("encrypted value found but %s is not set", EncryptionKeyEnv)
		}
		data, err := encryptor.DecryptString(s, pass)
		if err != nil {
			return "", fmt.Errorf("failed to decrypt value: %w", err)
		}
		plain = string(data)
	}
	c.used[s] = plain
	return plain, nil
}

func (g *Goma) decryptConfig() error {
	c := &g.decrypted
	c.mu.Lock()
	defer c.mu.Unlock()
	c.begin()
	if err := decryptTLSCertificates(c, &g.gateway.TLS); err != nil {
		return fmt.Errorf("gateway tls: %w", err)
	}
	for i := range g.dynamicRoutes {
		route := &g.dynamicRoutes[i]
		if err := decryptTLS(c, &route.TLS.Certificate); err != nil {
			return fmt.Errorf("route %q tls: %w", route.Name, err)
		}
	}
	for i := range g.dynamicMiddlewares {
		if err := decryptMiddlewareRule(c, &g.dynamicMiddlewares[i]); err != nil {
			return err
		}
	}
	c.commit()
	return nil
}

func decryptMiddlewareRule(c *decryptCache, m *Middleware) error {
	raw, ok := m.Rule.(string)
	if !ok || !encryptor.IsEncrypted(raw) {
		return nil
	}
	plain, err := c.decrypt(raw)
	if err != nil {
		return fmt.Errorf("middleware %q rule: %w", m.Name, err)
	}
	rule, err := decodeRuleBytes(m.Type, []byte(plain))
	if err != nil {
		return fmt.Errorf("middleware %q rule: %w", m.Name, err)
	}
	m.Rule = rule
	return nil
}

// decryptTLSCertificates decrypts every TLS field in a TlsCertificates block.
func decryptTLSCertificates(c *decryptCache, t *TlsCertificates) error {
	if err := decryptTLS(c, &t.Default); err != nil {
		return err
	}
	for i := range t.Certificates {
		if err := decryptTLS(c, &t.Certificates[i]); err != nil {
			return err
		}
	}
	clientCA, err := c.decrypt(t.ClientAuth.ClientCA)
	if err != nil {
		return err
	}
	t.ClientAuth.ClientCA = clientCA
	return nil
}

// decryptTLS decrypts the certificate and key of a single TLS pair in place.
func decryptTLS(c *decryptCache, t *TLS) error {
	cert, err := c.decrypt(t.Cert)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	key, err := c.decrypt(t.Key)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	t.Cert = cert
	t.Key = key
	return nil
}
