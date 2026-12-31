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

package certmanager

import (
	"reflect"
	"testing"
)

func TestSetAllowedHostsFiltersWildcardsForHTTP01Only(t *testing.T) {
	domains := []Domain{
		{Name: "mixed", Hosts: []string{"*.example.com", "example.com"}},
		{Name: "wildcard", Hosts: []string{"*.example.org"}},
		{Name: "placeholder", Hosts: []string{"{sub}.example.net", "example.net"}},
		{Name: "plain", Hosts: []string{"api.example.com"}},
	}
	filtered := []Domain{
		{Name: "mixed", Hosts: []string{"example.com"}},
		{Name: "placeholder", Hosts: []string{"example.net"}},
		{Name: "plain", Hosts: []string{"api.example.com"}},
	}
	tests := []struct {
		name string
		cfg  ProviderConfig
		want []Domain
	}{
		{"default challenge", ProviderConfig{Type: CertAcmeProvider}, filtered},
		{"http-01", ProviderConfig{Type: CertAcmeProvider, Acme: Acme{ChallengeType: HTTP01}}, filtered},
		{"dns-01", ProviderConfig{Type: CertAcmeProvider, Acme: Acme{ChallengeType: DNS01}}, domains},
		{"vault", ProviderConfig{Type: CertVaultProvider}, domains},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &provider{cfg: tt.cfg}
			p.setAllowedHosts(domains)
			if !reflect.DeepEqual(p.allowedHosts, tt.want) {
				t.Errorf("allowedHosts = %v, want %v", p.allowedHosts, tt.want)
			}
		})
	}
	if len(domains[0].Hosts) != 2 {
		t.Error("the caller's domains were modified")
	}
}

func TestHTTP01WildcardDoesNotClaimSubdomains(t *testing.T) {
	p := &provider{name: "le", cfg: ProviderConfig{Type: CertAcmeProvider}}
	p.setAllowedHosts([]Domain{{Name: "r", Hosts: []string{"*.example.com", "example.com"}}})
	cm := &CertManager{providers: map[string]*provider{"le": p}}

	if cm.providerForSNI("random.example.com") != nil {
		t.Error("a subdomain of an HTTP-01 wildcard must not trigger an order")
	}
	if cm.providerForSNI("example.com") != p {
		t.Error("the literal host must still be issued")
	}
}

func TestWildcardWarningIsRecordedOnce(t *testing.T) {
	p := &provider{cfg: ProviderConfig{Type: CertAcmeProvider}}
	domains := []Domain{{Name: "r", Hosts: []string{"*.example.com"}}}
	p.setAllowedHosts(domains)
	p.setAllowedHosts(domains)
	if len(p.warnedHosts) != 1 {
		t.Errorf("warnedHosts = %v, want one entry", p.warnedHosts)
	}
}
