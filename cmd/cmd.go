// Package cmd implements the tunnelplan command line interface.
package cmd

import (
	"fmt"
	"os"
)

// DefaultConfigPath is the fleet-wide configuration file location.
const DefaultConfigPath = "/etc/tunnelplan.toml"

const usage = `usage: tunnelplan <command> [arguments]

Commands:
  check [--local] [--apply] FILE   validate a tunnelplan.toml file (FILE may be - for stdin)
  generate [flags]                 generate networkd units for this host into /run/systemd/network
  firewall up|down [flags]         insert or delete iptables rules for this host's tunnels
`

// Execute dispatches a command line (excluding argv[0]) to a subcommand.
func Execute(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("no command given")
	}
	switch args[0] {
	case "check":
		return runCheck(args[1:])
	case "generate":
		return runGenerate(args[1:])
	case "firewall":
		return runFirewall(args[1:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return nil
	default:
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

// localHostname returns the short hostname of this machine.
func localHostname() (string, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return "", err
	}
	for i, r := range hostname {
		if r == '.' {
			return hostname[:i], nil
		}
	}
	return hostname, nil
}
