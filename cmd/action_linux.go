package cmd

import (
	"fmt"
	"time"

	"github.com/PoriyaVali/V2bX/common/exec"
	"github.com/spf13/cobra"
)

var logLines int

var (
	startCommand = cobra.Command{
		Use:          "start",
		Short:        "Start V2bX service",
		SilenceUsage: true,
		RunE:         startHandle,
	}
	stopCommand = cobra.Command{
		Use:          "stop",
		Short:        "Stop V2bX service",
		SilenceUsage: true,
		RunE:         stopHandle,
	}
	restartCommand = cobra.Command{
		Use:          "restart",
		Short:        "Restart V2bX service",
		SilenceUsage: true,
		RunE:         restartHandle,
	}
	logCommand = cobra.Command{
		Use:   "log",
		Short: "Output V2bX log (follows live by default)",
		Run: func(_ *cobra.Command, _ []string) {
			if logLines > 0 {
				exec.RunCommandStd("journalctl", "-u", "V2bX.service",
					"--no-pager", "-n", fmt.Sprintf("%d", logLines))
			} else {
				exec.RunCommandStd("journalctl", "-u", "V2bX.service",
					"-e", "--no-pager", "-f")
			}
		},
	}
)

func init() {
	logCommand.PersistentFlags().IntVar(&logLines, "lines", 0, "show last N lines instead of following live")
	command.AddCommand(&startCommand)
	command.AddCommand(&stopCommand)
	command.AddCommand(&restartCommand)
	command.AddCommand(&logCommand)
}

func startHandle(_ *cobra.Command, _ []string) error {
	r, err := checkRunning()
	if err != nil {
		fmt.Println(Err("check status error: ", err))
		fmt.Println(Err("V2bX start failed | راه‌اندازی V2bX ناموفق بود"))
		return fmt.Errorf("check status: %w", err)
	}
	if r {
		// Stop here. It used to carry on, "start" the running service and
		// then report "started successfully" as if it had done something.
		fmt.Println(Ok("V2bX is already running. Use 'V2bX restart' to restart. | V2bX در حال اجرا است، برای راه‌اندازی مجدد از restart استفاده کنید"))
		return nil
	}
	_, err = exec.RunCommandByShell("systemctl start V2bX.service")
	if err != nil {
		fmt.Println(Err("exec start cmd error: ", err))
		fmt.Println(Err("V2bX start failed | راه‌اندازی V2bX ناموفق بود"))
		return fmt.Errorf("start service: %w", err)
	}
	time.Sleep(time.Second * 3)
	r, err = checkRunning()
	if err != nil {
		fmt.Println(Err("check status error: ", err))
		fmt.Println(Err("V2bX start failed | راه‌اندازی V2bX ناموفق بود"))
		return fmt.Errorf("check status after start: %w", err)
	}
	if !r {
		fmt.Println(Err("V2bX may have failed to start. Check logs with: V2bX log | V2bX ممکن است راه‌اندازی نشده باشد، لاگ را بررسی کنید: V2bX log"))
		return fmt.Errorf("V2bX failed to start")
	}
	fmt.Println(Ok("V2bX started successfully. Use 'V2bX log' to view logs. | V2bX با موفقیت راه‌اندازی شد"))
	return nil
}

func stopHandle(_ *cobra.Command, _ []string) error {
	_, err := exec.RunCommandByShell("systemctl stop V2bX.service")
	if err != nil {
		fmt.Println(Err("exec stop cmd error: ", err))
		fmt.Println(Err("V2bX stop failed | توقف V2bX ناموفق بود"))
		return fmt.Errorf("stop service: %w", err)
	}
	time.Sleep(2 * time.Second)
	r, err := checkRunning()
	if err != nil {
		fmt.Println(Err("check status error:", err))
		fmt.Println(Err("V2bX stop failed | توقف V2bX ناموفق بود"))
		return fmt.Errorf("check status after stop: %w", err)
	}
	if r {
		fmt.Println(Err("V2bX stop failed, may have exceeded timeout. Check logs later. | توقف V2bX ناموفق بود، لاگ را بررسی کنید"))
		return fmt.Errorf("V2bX failed to stop")
	}
	fmt.Println(Ok("V2bX stopped successfully | V2bX با موفقیت متوقف شد"))
	return nil
}

func restartHandle(_ *cobra.Command, _ []string) error {
	fmt.Println(Warn("Restarting V2bX... | در حال راه‌اندازی مجدد..."))
	_, err := exec.RunCommandByShell("systemctl restart V2bX.service")
	if err != nil {
		fmt.Println(Err("exec restart cmd error: ", err))
		fmt.Println(Err("V2bX restart failed | راه‌اندازی مجدد V2bX ناموفق بود"))
		return fmt.Errorf("restart service: %w", err)
	}
	time.Sleep(2 * time.Second)
	r, err := checkRunning()
	if err != nil {
		fmt.Println(Err("check status error: ", err))
		fmt.Println(Err("V2bX restart failed | راه‌اندازی مجدد V2bX ناموفق بود"))
		return fmt.Errorf("check status after restart: %w", err)
	}
	if !r {
		fmt.Println(Err("V2bX failed to start. Recent logs | لاگ اخیر:"))
		exec.RunCommandStd("journalctl", "-u", "V2bX.service", "--no-pager", "-n", "20")
		return fmt.Errorf("V2bX failed to restart")
	}
	fmt.Println(Ok("V2bX restarted successfully | V2bX با موفقیت مجدداً راه‌اندازی شد"))
	fmt.Println(Warn("\n--- Recent logs | لاگ اخیر ---"))
	exec.RunCommandStd("journalctl", "-u", "V2bX.service", "--no-pager", "-n", "10")
	return nil
}
