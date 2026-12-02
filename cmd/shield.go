package cmd

import (
	"fmt"

	"github.com/PoriyaVali/V2bX/common/shield"
	"github.com/spf13/cobra"
)

var shieldCommand = cobra.Command{
	Use:   "shield",
	Short: "Show the attack shield, or lift a ban",
}

func init() {
	shieldCommand.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show the shield's mode, open ports, bans and dropped packets",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			s, err := shield.Status()
			if err != nil {
				return err
			}
			fmt.Print(s)
			return nil
		},
	}, &cobra.Command{
		Use:   "unban <ip>",
		Short: "Lift an address's ban now",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := shield.Unban(args[0]); err != nil {
				return err
			}
			fmt.Println("Unbanned", args[0])
			return nil
		},
	})
	command.AddCommand(&shieldCommand)
}
