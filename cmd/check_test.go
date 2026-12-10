package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckCommandConfigFlag(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, []byte(`{"Cores":[{"Type":"mdns"}],"Nodes":[{"ApiHost":"https://panel.example.test","ApiKey":"k","NodeID":1,"NodeType":"mdns"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	invalidPath := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalidPath, []byte(`{broken`), 0600); err != nil {
		t.Fatal(err)
	}

	orig := checkConfig
	defer func() { checkConfig = orig }()

	var out bytes.Buffer
	checkCommand.SetOut(&out)
	checkCommand.SetErr(&out)
	if err := checkCommand.Flags().Set("config", validPath); err != nil {
		t.Fatal(err)
	}
	if err := checkCommand.RunE(&checkCommand, nil); err != nil {
		t.Fatalf("valid config failed check: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "Config parses") || !strings.Contains(out.String(), "mdns") {
		t.Fatalf("unexpected check output:\n%s", out.String())
	}

	out.Reset()
	if err := checkCommand.Flags().Set("config", invalidPath); err != nil {
		t.Fatal(err)
	}
	if err := checkCommand.RunE(&checkCommand, nil); err == nil {
		t.Fatal("invalid config passed check")
	}
	if !strings.Contains(out.String(), "Config is not valid") {
		t.Fatalf("expected invalid config message, got:\n%s", out.String())
	}
}
