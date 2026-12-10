package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func Test_executeX25519(t *testing.T) {
	executeX25519()
}

func TestExecuteX25519EnterDefaultYesAndRandom(t *testing.T) {
	var enterOut, yesOut, noOut bytes.Buffer
	executeX25519WithIO(strings.NewReader("\n42\nVLESS\nsecret-token\n"), &enterOut)
	executeX25519WithIO(strings.NewReader("y\n42\nvless\nsecret-token\n"), &yesOut)
	if !strings.Contains(enterOut.String(), "Private key: ") || !strings.Contains(enterOut.String(), "Public key: ") {
		t.Fatalf("missing key output: %s", enterOut.String())
	}
	if enterOut.String() != yesOut.String() {
		t.Fatalf("pressing Enter did not match explicit 'y':\nenter:\n%s\nyes:\n%s", enterOut.String(), yesOut.String())
	}

	executeX25519WithIO(strings.NewReader("n\n"), &noOut)
	if !strings.Contains(noOut.String(), "Private key: ") || !strings.Contains(noOut.String(), "Public key: ") {
		t.Fatalf("missing random key output: %s", noOut.String())
	}
	if strings.Contains(noOut.String(), "Enter node ID") {
		t.Fatalf("answering 'n' should not prompt for node info: %s", noOut.String())
	}
}
