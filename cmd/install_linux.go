package cmd

import (
	"bufio"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"strings"

	"github.com/PoriyaVali/V2bX/common/exec"
	"github.com/spf13/cobra"
)

var targetVersion string

var (
	updateCommand = cobra.Command{
		Use:   "update [version]",
		Short: "Update or downgrade V2bX to latest (or specified) version",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			fmt.Printf("Current version | نسخه فعلی: %s%s%s\n", yellow, version, plain)
			target := targetVersion
			if len(args) > 0 {
				target = args[0]
			}
			if target != "" {
				fmt.Printf("Target version  | نسخه هدف: %s%s%s\n", yellow, target, plain)
			} else {
				fmt.Println(Warn("Fetching latest version | دریافت آخرین نسخه..."))
			}
			// Stream the installer output live to the terminal so the user
			// can see download/build progress instead of a silent update.
			return updateInstallerCommand(target).Run()
		},
	}
	uninstallCommand = cobra.Command{
		Use:          "uninstall",
		Short:        "Uninstall V2bX",
		SilenceUsage: true,
		RunE:         uninstallHandle,
	}
	menuCommand = cobra.Command{
		Use:          "menu",
		Short:        "Open the interactive management menu | باز کردن منوی مدیریت",
		SilenceUsage: true,
		RunE: func(_ *cobra.Command, _ []string) error {
			return menuInstallerCommand().Run()
		},
	}
)

func updateInstallerCommand(target string) *osexec.Cmd {
	// Fetch successfully before running Bash. Process substitution can turn a
	// failed curl into an empty script that exits zero. Pass the requested tag
	// as a positional argument, so shell metacharacters cannot become commands.
	const script = `installer=$(curl -fLsS --connect-timeout 10 --max-time 60 https://raw.githubusercontent.com/PoriyaVali/V2bX/dev_new/install.sh) || exit "$?"
[[ -n "$installer" ]] || { echo "Empty installer | اسکریپت نصب خالی است" >&2; exit 1; }
bash -s -- update "$1" <<< "$installer"`
	process := osexec.Command("bash", "-c", script, "v2bx-update", target)
	process.Stdin = os.Stdin
	process.Stdout = os.Stdout
	process.Stderr = os.Stderr
	return process
}

func menuInstallerCommand() *osexec.Cmd {
	// Fetch successfully into a temporary file before invoking Bash so failed
	// downloads fail non-zero and stdin stays attached to the user's terminal
	// for interactive menu prompts.
	const script = `tmp=$(mktemp) || exit 1
trap 'rm -f -- "$tmp"' EXIT
curl -fLsS --connect-timeout 10 --max-time 60 -o "$tmp" https://raw.githubusercontent.com/PoriyaVali/V2bX/dev_new/install.sh || exit "$?"
[[ -s "$tmp" ]] || { echo "Empty installer | اسکریپت نصب خالی است" >&2; exit 1; }
bash "$tmp"`
	process := osexec.Command("bash", "-c", script, "v2bx-menu")
	process.Stdin = os.Stdin
	process.Stdout = os.Stdout
	process.Stderr = os.Stderr
	return process
}

func init() {
	updateCommand.PersistentFlags().StringVar(&targetVersion, "version", "", "update target version")
	command.AddCommand(&updateCommand)
	command.AddCommand(&uninstallCommand)
	command.AddCommand(&menuCommand)
}

func confirmUninstall(in io.Reader, out io.Writer) (bool, error) {
	fmt.Fprintln(out, Warn("Are you sure you want to uninstall V2bX? | آیا مطمئنید که می‌خواهید V2bX را حذف کنید؟ (Y/n)"))
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !(err == io.EOF && len(line) > 0) {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "" || ans == "y" || ans == "yes", nil
}

func uninstallHandle(cmd *cobra.Command, _ []string) error {
	var in io.Reader = os.Stdin
	var out io.Writer = os.Stdout
	if cmd != nil {
		if r := cmd.InOrStdin(); r != nil {
			in = r
		}
		out = cmd.OutOrStdout()
	}
	ok, err := confirmUninstall(in, out)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(out, "Uninstall cancelled | حذف لغو شد")
		return nil
	}
	return performUninstall(out)
}

func performUninstall(out io.Writer) error {
	if _, err := osexec.LookPath("rc-service"); err == nil {
		_, _ = exec.RunCommandByShell("rc-service V2bX stop 2>/dev/null || true")
		_, _ = exec.RunCommandByShell("rc-update del V2bX 2>/dev/null || true")
		_ = os.Remove("/etc/init.d/V2bX")
	} else if _, err := osexec.LookPath("systemctl"); err == nil {
		_, _ = exec.RunCommandByShell("systemctl stop V2bX 2>/dev/null || true")
		_, _ = exec.RunCommandByShell("systemctl disable V2bX 2>/dev/null || true")
		_ = os.Remove("/etc/systemd/system/V2bX.service")
		_, _ = exec.RunCommandByShell("systemctl daemon-reload 2>/dev/null || true")
		_, _ = exec.RunCommandByShell("systemctl reset-failed 2>/dev/null || true")
	}
	if _, err := osexec.LookPath("nft"); err == nil {
		_, _ = exec.RunCommandByShell("nft delete table inet v2bx_shield 2>/dev/null || true")
	}
	for _, target := range []string{"/usr/local/V2bX", "/usr/bin/V2bX", "/usr/bin/v2bx", "/bin/V2bX"} {
		if err := os.RemoveAll(target); err != nil {
			fmt.Fprintln(out, Err("remove ", target, " error: ", err))
			fmt.Fprintln(out, Err("Uninstall failed | حذف ناموفق بود"))
			return fmt.Errorf("remove %s: %w", target, err)
		}
	}
	fmt.Fprintln(out, Ok("V2bX uninstalled. Config preserved at /etc/V2bX/ | V2bX حذف شد. تنظیمات در /etc/V2bX/ باقی است"))
	return nil
}
