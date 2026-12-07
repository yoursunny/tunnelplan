package cmd

import (
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/yoursunny/tunnelplan/pkg/config"
)

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	local := fs.Bool("local", false, "also verify this machine is a node in the file and holds its endpoint addresses")
	apply := fs.Bool("apply", false, "if all checks pass, replace "+DefaultConfigPath+" with the file (requires root, implies --local)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: tunnelplan check [--local] [--apply] FILE\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return fmt.Errorf("exactly one FILE argument is required")
	}
	if *apply {
		*local = true
	}

	data, err := readConfigArg(fs.Arg(0))
	if err != nil {
		return err
	}
	cfg, err := config.Load(data)
	if err != nil {
		return fmt.Errorf("%s: %w", fs.Arg(0), err)
	}

	errs := cfg.Validate()
	if *local {
		hostname, err := localHostname()
		if err != nil {
			return err
		}
		addrs, err := localAddresses()
		if err != nil {
			return err
		}
		errs = append(errs, cfg.LocalCheck(hostname, addrs)...)
	}
	if len(errs) > 0 {
		for _, err := range errs {
			fmt.Fprintf(os.Stderr, "%s: %v\n", fs.Arg(0), err)
		}
		return fmt.Errorf("%d check(s) failed", len(errs))
	}

	if *apply {
		if os.Geteuid() != 0 {
			return fmt.Errorf("--apply requires root")
		}
		if err := applyConfig(data); err != nil {
			return err
		}
		fmt.Printf("%s: ok (%s), installed as %s\n", fs.Arg(0), cfg.Describe(), DefaultConfigPath)
		return nil
	}
	fmt.Printf("%s: ok (%s)\n", fs.Arg(0), cfg.Describe())
	return nil
}

// readConfigArg reads a config file, or stdin when the path is "-".
func readConfigArg(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

// localAddresses returns the set of IP addresses assigned to local interfaces.
func localAddresses() (map[netip.Addr]bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	set := map[netip.Addr]bool{}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ipnet.IP); ok {
			set[addr.Unmap()] = true
		}
	}
	return set, nil
}

// applyConfig atomically replaces DefaultConfigPath with data: the new file
// is written to a temporary file in the same directory and renamed over the
// target, so a crash cannot leave a truncated config behind.
func applyConfig(data []byte) error {
	dir := filepath.Dir(DefaultConfigPath)
	tmp, err := os.CreateTemp(dir, ".tunnelplan-*.toml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), DefaultConfigPath)
}
