// Command tunnelplan generates systemd-networkd tunnel configuration and
// firewall rules from a single declarative file, /etc/tunnelplan.toml.
package main

import (
	"fmt"
	"os"

	"github.com/yoursunny/tunnelplan/cmd"
)

func main() {
	if err := cmd.Execute(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "tunnelplan: %v\n", err)
		os.Exit(1)
	}
}
