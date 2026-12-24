package node

import (
	"crypto/ecdsa"
	"crypto/tls"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSelfSignedCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := generateSelfSslCertificate("node.example", certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("the pair does not load: %v", err)
	}
	// An RSA key costs 1 ms of CPU for each handshake.
	if _, ok := pair.PrivateKey.(*ecdsa.PrivateKey); !ok {
		t.Fatalf("the key is a %T", pair.PrivateKey)
	}
	key, _ := os.ReadFile(keyPath)
	if !strings.HasPrefix(string(key), "-----BEGIN EC PRIVATE KEY-----") {
		t.Fatalf("key is not labelled as the EC key it is: %.31q", key)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(keyPath); st.Mode().Perm() != 0o600 {
			t.Fatalf("private key mode %v, want 0600", st.Mode().Perm())
		}
	}
}
