package cmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateInstallerCommand(t *testing.T) {
	for _, name := range []string{"bare", "prefixed", "latest", "literal", "download_failure", "empty_installer", "installer_failure"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			trace := filepath.Join(root, "args")
			injected := filepath.Join(root, "injected")
			target := "1.7.2"
			switch name {
			case "prefixed":
				target = "v1.7.2"
			case "latest":
				target = ""
			case "literal":
				target = "1.7.2; touch " + injected
			}
			installer := "printf '%s\\n' \"$@\" > \"$UPDATE_TEST_TRACE\"\n"
			if name == "installer_failure" {
				installer += "exit 17\n"
			}
			curl := "#!/bin/sh\ncat <<'INSTALLER'\n" + installer + "INSTALLER\n"
			if name == "download_failure" {
				curl = "#!/bin/sh\nexit 22\n"
			} else if name == "empty_installer" {
				curl = "#!/bin/sh\nexit 0\n"
			}
			if err := os.WriteFile(filepath.Join(root, "curl"), []byte(curl), 0755); err != nil {
				t.Fatal(err)
			}
			process := updateInstallerCommand(target)
			process.Env = append(os.Environ(), "PATH="+root+string(os.PathListSeparator)+os.Getenv("PATH"), "UPDATE_TEST_TRACE="+trace)
			var output bytes.Buffer
			process.Stdin = nil
			process.Stdout, process.Stderr = &output, &output
			runErr := process.Run()
			wantFailure := name == "download_failure" || name == "empty_installer" || name == "installer_failure"
			if (runErr != nil) != wantFailure {
				t.Fatalf("error=%v, output=%s", runErr, output.String())
			}
			if name == "download_failure" || name == "empty_installer" {
				if _, err := os.Stat(trace); !os.IsNotExist(err) {
					t.Fatal("installer ran despite failed or empty download")
				}
				return
			}
			actual, err := os.ReadFile(trace)
			if err != nil {
				t.Fatal(err)
			}
			if string(actual) != fmt.Sprintf("update\n%s\n", target) {
				t.Fatalf("argument changed: %q", actual)
			}
			if _, err := os.Stat(injected); !os.IsNotExist(err) {
				t.Fatal("target was interpreted as shell code")
			}
			if name == "installer_failure" && !strings.Contains(runErr.Error(), "exit status 17") {
				t.Fatalf("installer exit status lost: %v", runErr)
			}
		})
	}
}

func TestUpdateRejectsExtraVersionArguments(t *testing.T) {
	if err := updateCommand.Args(&updateCommand, []string{"1.7.2", "1.7.3"}); err == nil {
		t.Fatal("multiple target versions accepted")
	}
}

func TestMenuInstallerCommand(t *testing.T) {
	for _, name := range []string{"success_with_stdin", "download_failure", "empty_installer", "installer_failure"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			trace := filepath.Join(root, "trace")
			installer := "read -r choice\nprintf 'choice=%s\\n' \"$choice\" > \"$MENU_TEST_TRACE\"\n"
			if name == "installer_failure" {
				installer += "exit 19\n"
			}
			// Handle curl -o <path> <url>
			curl := `#!/bin/sh
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; shift 2; else shift; fi
done
`
			switch name {
			case "download_failure":
				curl += "exit 22\n"
			case "empty_installer":
				curl += ": > \"$out\"\nexit 0\n"
			default:
				curl += "cat <<'INSTALLER' > \"$out\"\n" + installer + "INSTALLER\n"
			}
			if err := os.WriteFile(filepath.Join(root, "curl"), []byte(curl), 0755); err != nil {
				t.Fatal(err)
			}
			process := menuInstallerCommand()
			process.Env = append(os.Environ(), "PATH="+root+string(os.PathListSeparator)+os.Getenv("PATH"), "MENU_TEST_TRACE="+trace)
			var output bytes.Buffer
			process.Stdin = strings.NewReader("0\n")
			process.Stdout, process.Stderr = &output, &output
			runErr := process.Run()
			wantFailure := name != "success_with_stdin"
			if (runErr != nil) != wantFailure {
				t.Fatalf("error=%v, output=%s", runErr, output.String())
			}
			if name == "download_failure" || name == "empty_installer" {
				if _, err := os.Stat(trace); !os.IsNotExist(err) {
					t.Fatal("menu installer ran despite failed or empty download")
				}
				return
			}
			actual, err := os.ReadFile(trace)
			if err != nil {
				t.Fatal(err)
			}
			if string(actual) != "choice=0\n" {
				t.Fatalf("stdin was not preserved for interactive menu: %q", actual)
			}
			if name == "installer_failure" && !strings.Contains(runErr.Error(), "exit status 19") {
				t.Fatalf("menu exit status lost: %v", runErr)
			}
		})
	}
}

func TestConfirmUninstall(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"\n", true},
		{"y\n", true},
		{"Y\n", true},
		{"yes\n", true},
		{"n\n", false},
		{"no\n", false},
	} {
		var out bytes.Buffer
		got, err := confirmUninstall(strings.NewReader(tc.in), &out)
		if err != nil {
			t.Fatalf("input %q: unexpected err %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("confirmUninstall(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
