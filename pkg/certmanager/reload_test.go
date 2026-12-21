/*
Copyright 2024 Jonas Kaninda

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package certmanager

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func leafFor(t *testing.T, hosts ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(72 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func served(t *testing.T, cm *CertManager, host string) *tls.Certificate {
	t.Helper()
	cert, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
	if err != nil {
		t.Fatalf("GetCertificate(%s): %v", host, err)
	}
	return cert
}

func TestReplaceCertificatesDropsRemovedHosts(t *testing.T) {
	acme := certFor("notes.example.com")
	cm := &CertManager{
		customCerts: map[string]*CertificateInfo{},
		providers:   map[string]*provider{"acme": {name: "acme", certs: map[string]*CertificateInfo{"notes.example.com": acme}}},
	}
	custom := leafFor(t, "notes.example.com", "*.notes.example.com")
	other := leafFor(t, "shop.example.com")

	cm.ReplaceCertificates([]tls.Certificate{custom, other})
	if got := served(t, cm, "notes.example.com"); string(got.Certificate[0]) != string(custom.Certificate[0]) {
		t.Fatal("custom certificate not served")
	}

	cm.ReplaceCertificates([]tls.Certificate{other})
	if got := served(t, cm, "notes.example.com"); got != acme.Certificate {
		t.Error("a dropped custom certificate still shadows the provider's certificate")
	}
	if _, ok := cm.customCerts["*.notes.example.com"]; ok {
		t.Error("the dropped certificate's SAN is still pooled")
	}
	if got := served(t, cm, "shop.example.com"); string(got.Certificate[0]) != string(other.Certificate[0]) {
		t.Error("a kept certificate was lost")
	}

	cm.ReplaceCertificates(nil)
	if len(cm.customCerts) != 0 {
		t.Errorf("empty reload left %d pooled hosts", len(cm.customCerts))
	}
}

func TestReplaceCertificatesLaterWins(t *testing.T) {
	cm := &CertManager{customCerts: map[string]*CertificateInfo{}}
	first, second := leafFor(t, "example.com"), leafFor(t, "example.com")
	cm.ReplaceCertificates([]tls.Certificate{first, second})
	if got := served(t, cm, "example.com"); string(got.Certificate[0]) != string(second.Certificate[0]) {
		t.Error("the later certificate should win a shared host")
	}
}
