package vmess

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These files are the ones of ../sing-vmess, but for the module they import.
// What is changed there belongs here as well.
func TestSharedFilesAreTheSame(t *testing.T) {
	for _, name := range []string{
		"chunk_batch.go", "chunk_batch_test.go", "chunk_length_aead.go", "chunk_length_stream.go",
		"mux.go", "mux_stream.go", "mux_test.go", "protocol.go", "service_race_test.go", "users.go", "users_test.go",
	} {
		theirs, err := os.ReadFile(filepath.Join("..", "sing-vmess", name))
		if err != nil {
			t.Fatal(err)
		}
		ours, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ReplaceAll(string(theirs), "github.com/sagernet/sing/", "github.com/metacubex/sing/") != string(ours) {
			t.Errorf("%s is not the one of sing-vmess", name)
		}
	}
}
