package cmd

import (
	"fmt"

	"github.com/PoriyaVali/V2bX/common/systime"
	"github.com/beevik/ntp"
	"github.com/spf13/cobra"
)

var ntpServer string

var commandSyncTime = &cobra.Command{
	Use:          "synctime",
	Short:        "Sync time from ntp server",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         synctimeHandle,
}

func init() {
	commandSyncTime.Flags().StringVar(&ntpServer, "server", "time.apple.com", "ntp server")
	command.AddCommand(commandSyncTime)
}

func synctimeHandle(_ *cobra.Command, _ []string) error {
	t, err := ntp.Time(ntpServer)
	if err != nil {
		fmt.Println(Err("get time from server error: ", err))
		fmt.Println(Err("Time sync failed | همگام‌سازی زمان ناموفق بود"))
		return fmt.Errorf("get time from %s: %w", ntpServer, err)
	}
	err = systime.SetSystemTime(t)
	if err != nil {
		fmt.Println(Err("set system time error: ", err))
		fmt.Println(Err("Time sync failed | همگام‌سازی زمان ناموفق بود"))
		return fmt.Errorf("set system time: %w", err)
	}
	fmt.Println(Ok("Time sync successful | همگام‌سازی زمان با موفقیت انجام شد"))
	return nil
}
