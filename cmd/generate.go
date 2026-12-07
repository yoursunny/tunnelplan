package cmd

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/yoursunny/tunnelplan/pkg/config"
	"github.com/yoursunny/tunnelplan/pkg/networkd"
)

// DefaultNetworkdDir is where generated units are written: volatile storage
// that disappears on reboot, so a tunnel removed from the config file leaves
// no trace after a reboot.
const DefaultNetworkdDir = "/run/systemd/network"

func runGenerate(args []string) error {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	configPath := fs.String("config", DefaultConfigPath, "path to tunnelplan.toml")
	networkdDir := fs.String("networkd", DefaultNetworkdDir, "output directory for generated units")
	dryRun := fs.Bool("dry-run", false, "print the generated files without writing them")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: tunnelplan generate [--config FILE] [--networkd DIR] [--dry-run]\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	data, err := os.ReadFile(*configPath)
	if err != nil {
		return err
	}
	cfg, err := config.Load(data)
	if err != nil {
		return fmt.Errorf("%s: %w", *configPath, err)
	}
	if errs := cfg.Validate(); len(errs) > 0 {
		for _, err := range errs {
			fmt.Fprintf(os.Stderr, "%s: %v\n", *configPath, err)
		}
		return fmt.Errorf("%d check(s) failed, refusing to generate", len(errs))
	}

	hostname, err := localHostname()
	if err != nil {
		return err
	}
	hexname, _, ok := cfg.NodeByHostname(hostname)
	if !ok {
		return fmt.Errorf("this machine (hostname %q) is not a node in %s", hostname, *configPath)
	}
	ifaces, err := cfg.Ifaces(hexname)
	if err != nil {
		return err
	}
	files := networkd.Render(ifaces)

	if *dryRun {
		for _, file := range files {
			fmt.Printf("--- %s\n%s", file.Name, file.Contents)
		}
		return nil
	}

	if err := os.MkdirAll(*networkdDir, 0o755); err != nil {
		return err
	}
	wanted := map[string]bool{}
	for _, file := range files {
		wanted[file.Name] = true
		target := filepath.Join(*networkdDir, file.Name)
		tmp := target + ".tmp"
		if err := os.WriteFile(tmp, []byte(file.Contents), 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, target); err != nil {
			return err
		}
	}
	// Remove units of tunnels that no longer exist. On a fresh boot the
	// directory is empty anyway; this matters for manual re-runs.
	entries, err := os.ReadDir(*networkdDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "tunnelplan-") &&
			(strings.HasSuffix(name, ".netdev") || strings.HasSuffix(name, ".network")) &&
			!wanted[name] {
			if err := os.Remove(filepath.Join(*networkdDir, name)); err != nil {
				return err
			}
		}
	}
	return nil
}
