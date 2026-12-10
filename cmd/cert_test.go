package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestCertPEM(t *testing.T, path string, dnsNames []string, cn string, notAfter time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    notAfter.Add(-24 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCertDiscoveryAllSourcesAndDeduplication(t *testing.T) {
	baseDir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// (a) Custom file-mode cert from config.json (using {domain} expansion)
	customCert := filepath.Join(baseDir, "custom", "custom.example.test.pem")
	writeTestCertPEM(t, customCert, []string{"custom.example.test"}, "custom.example.test", now.Add(45*24*time.Hour))

	// (b) Managed ACME cert under <baseDir>/certs/<domain>/fullchain.pem, ALSO referenced in config.json (must deduplicate!)
	managedCert := filepath.Join(baseDir, "certs", "managed.example.test", "fullchain.pem")
	writeTestCertPEM(t, managedCert, nil, "managed.example.test", now.Add(60*24*time.Hour))

	// Another managed ACME cert only on disk (no SAN/CN -> fallback to parent dir)
	diskOnlyManaged := filepath.Join(baseDir, "certs", "parentdir.example.test", "fullchain.pem")
	writeTestCertPEM(t, diskOnlyManaged, nil, "", now.Add(20*24*time.Hour))

	// (c) Legacy <baseDir>/*.cer cert (no SAN/CN -> fallback to filename stem)
	legacyCert := filepath.Join(baseDir, "legacy.example.test.cer")
	writeTestCertPEM(t, legacyCert, nil, "", now.Add(90*24*time.Hour))

	cfgPath := filepath.Join(baseDir, "config.json")
	cfgData, err := json.Marshal(map[string]any{
		"Nodes": []map[string]any{
			{
				"Core":     "sing",
				"ApiHost":  "https://panel.example.test",
				"ApiKey":   "k",
				"NodeType": "vless",
				"NodeID":   1,
				"CertConfig": map[string]any{
					"CertMode":   "file",
					"CertDomain": "custom.example.test",
					"CertFile":   filepath.Join(baseDir, "custom", "{domain}.pem"),
					"KeyFile":    filepath.Join(baseDir, "custom", "{domain}.key"),
				},
			},
			{
				"Core":     "sing",
				"ApiHost":  "https://panel.example.test",
				"ApiKey":   "k",
				"NodeType": "anytls",
				"NodeID":   2,
				"CertConfig": map[string]any{
					"CertMode":   "http",
					"CertDomain": "managed.example.test",
					// Uncleaned path to verify deduplication by cleaned path
					"CertFile": filepath.Join(baseDir, "certs", "managed.example.test", ".", "fullchain.pem"),
					"KeyFile":  filepath.Join(baseDir, "certs", "managed.example.test", "private.key"),
				},
			},
			{
				"Core":     "sing",
				"ApiHost":  "https://panel.example.test",
				"ApiKey":   "k",
				"NodeType": "vless",
				"NodeID":   3,
				"CertConfig": map[string]any{
					"CertMode": "none",
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfgData, 0600); err != nil {
		t.Fatal(err)
	}

	candidates := discoverCertCandidates(baseDir, cfgPath)
	if len(candidates) != 4 {
		t.Fatalf("expected 4 deduplicated cert candidates, got %d: %+v", len(candidates), candidates)
	}

	var out bytes.Buffer
	renderCerts(&out, baseDir, cfgPath, now)
	text := out.String()
	for _, want := range []string{"custom.example.test", "managed.example.test", "parentdir.example.test", "legacy.example.test"} {
		if strings.Count(text, want) != 1 {
			t.Fatalf("expected domain %q once in output, got:\n%s", want, text)
		}
	}
}

func TestCertExpiredWithin24HoursShowsExpired(t *testing.T) {
	baseDir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Expired 2 hours ago: int(NotAfter.Sub(now).Hours() / 24) == 0, but MUST be EXPIRED!
	expiredSoon := filepath.Join(baseDir, "certs", "expired-2h.example.test", "fullchain.pem")
	writeTestCertPEM(t, expiredSoon, []string{"expired-2h.example.test"}, "", now.Add(-2*time.Hour))

	// Expiring in 2 hours: still valid -> Renew soon
	validSoon := filepath.Join(baseDir, "certs", "valid-2h.example.test", "fullchain.pem")
	writeTestCertPEM(t, validSoon, []string{"valid-2h.example.test"}, "", now.Add(2*time.Hour))

	// Valid for 60 days -> OK
	validOK := filepath.Join(baseDir, "certs", "valid-60d.example.test", "fullchain.pem")
	writeTestCertPEM(t, validOK, []string{"valid-60d.example.test"}, "", now.Add(60*24*time.Hour))

	var out bytes.Buffer
	renderCerts(&out, baseDir, filepath.Join(baseDir, "missing.json"), now)
	lines := strings.Split(out.String(), "\n")

	findLine := func(domain string) string {
		for _, l := range lines {
			if strings.Contains(l, domain) {
				return l
			}
		}
		t.Fatalf("domain %s not found in output:\n%s", domain, out.String())
		return ""
	}

	if l := findLine("expired-2h.example.test"); !strings.Contains(l, "EXPIRED") {
		t.Fatalf("cert expired 2h ago was not marked EXPIRED: %q", l)
	}
	if l := findLine("valid-2h.example.test"); !strings.Contains(l, "Renew soon") {
		t.Fatalf("cert expiring in 2h was not marked Renew soon: %q", l)
	}
	if l := findLine("valid-60d.example.test"); !strings.Contains(l, "OK") {
		t.Fatalf("cert valid for 60d was not marked OK: %q", l)
	}
}
