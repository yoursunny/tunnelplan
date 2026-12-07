package cmd

import (
	"flag"
	"fmt"
	"os"

	"github.com/yoursunny/tunnelplan/pkg/config"
	"github.com/yoursunny/tunnelplan/pkg/firewall"
)

func runFirewall(args []string) error {
	if len(args) == 0 || (args[0] != "up" && args[0] != "down") {
		return fmt.Errorf("usage: tunnelplan firewall up|down [--config FILE] [--dry-run]")
	}
	direction := args[0]

	fs := flag.NewFlagSet("firewall "+direction, flag.ContinueOnError)
	configPath := fs.String("config", DefaultConfigPath, "path to tunnelplan.toml")
	dryRun := fs.Bool("dry-run", false, "print the iptables commands without executing them")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	if *dryRun {
		if direction == "down" {
			for _, cmdline := range firewall.DownCommands() {
				fmt.Println(cmdline)
			}
			return nil
		}
		ifaces, err := localIfaces(*configPath)
		if err != nil {
			return err
		}
		for _, cmdline := range firewall.UpCommands(ifaces) {
			fmt.Println(cmdline)
		}
		return nil
	}

	if os.Geteuid() != 0 {
		return fmt.Errorf("firewall %s requires root (or use --dry-run)", direction)
	}
	if direction == "down" {
		// Down does not consult the config: it removes the chain whatever
		// tunnels existed when the rules were installed.
		return firewall.Down(firewall.ExecRunner{})
	}
	ifaces, err := localIfaces(*configPath)
	if err != nil {
		return err
	}
	return firewall.Up(firewall.ExecRunner{}, ifaces)
}

// localIfaces loads the config and resolves the tunnel interfaces of this
// machine, identified by its hostname.
func localIfaces(configPath string) ([]config.Iface, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", configPath, err)
	}
	if errs := cfg.Validate(); len(errs) > 0 {
		for _, err := range errs {
			fmt.Fprintf(os.Stderr, "%s: %v\n", configPath, err)
		}
		return nil, fmt.Errorf("%d check(s) failed, refusing to change firewall rules", len(errs))
	}
	hostname, err := localHostname()
	if err != nil {
		return nil, err
	}
	hexname, _, ok := cfg.NodeByHostname(hostname)
	if !ok {
		return nil, fmt.Errorf("this machine (hostname %q) is not a node in %s", hostname, configPath)
	}
	return cfg.Ifaces(hexname)
}
