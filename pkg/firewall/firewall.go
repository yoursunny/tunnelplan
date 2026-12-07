// Package firewall derives iptables rules from tunnel configuration.
//
// All rules live in a dedicated chain, TUNNELPLAN, jumped to from INPUT.
// The chain contains only permits for underlay tunnel traffic: the remote
// tunnel endpoint may send tunnel protocol packets (GRE or IPv6-in-IPv4) to
// the local endpoint. Traffic inside the tunnels is not handled here.
package firewall

import (
	"fmt"
	"os/exec"
	"strings"

	"github.com/yoursunny/tunnelplan/pkg/config"
)

// Chain is the dedicated iptables chain owned by tunnelplan.
const Chain = "TUNNELPLAN"

// rule is one permit rule within the chain.
type rule struct {
	tool  string // iptables or ip6tables
	proto string // gre or ipv6
	src   string // remote endpoint address
}

// rulesOf derives the permit rules for a set of interfaces.
func rulesOf(ifaces []config.Iface) []rule {
	var rules []rule
	for _, iface := range ifaces {
		r := rule{src: iface.Remote.String()}
		switch iface.Kind {
		case config.KindIP6GRE:
			r.tool, r.proto = "ip6tables", "gre"
		case config.KindGRE:
			r.tool, r.proto = "iptables", "gre"
		case config.KindSIT:
			r.tool, r.proto = "iptables", "ipv6"
		}
		rules = append(rules, r)
	}
	return rules
}

// Runner executes one command. It is an interface so that tests and dry runs
// can substitute a recording implementation.
type Runner interface {
	Run(name string, args ...string) error
}

// ExecRunner runs commands for real.
type ExecRunner struct{}

func (ExecRunner) Run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UpCommands returns the command sequence that installs the rules of the
// given interfaces, assuming a fresh boot state: create the chain, flush it,
// append every rule, and jump to it from INPUT. The sequence is what a dry
// run prints; Up executes the equivalent state-insensitive sequence.
func UpCommands(ifaces []config.Iface) []string {
	var cmds []string
	for _, tool := range []string{"iptables", "ip6tables"} {
		toolRules := filterTool(rulesOf(ifaces), tool)
		if len(toolRules) == 0 {
			continue
		}
		cmds = append(cmds,
			tool+" -N "+Chain,
			tool+" -F "+Chain,
		)
		for _, r := range toolRules {
			cmds = append(cmds, fmt.Sprintf("%s -A %s -s %s -p %s -j ACCEPT", tool, Chain, r.src, r.proto))
		}
		cmds = append(cmds, tool+" -I INPUT 1 -j "+Chain)
	}
	return cmds
}

// DownCommands returns the command sequence that removes the jump and the
// chain from both iptables and ip6tables.
func DownCommands() []string {
	var cmds []string
	for _, tool := range []string{"iptables", "ip6tables"} {
		cmds = append(cmds,
			tool+" -D INPUT -j "+Chain,
			tool+" -F "+Chain,
			tool+" -X "+Chain,
		)
	}
	return cmds
}

// Up installs the rules. It is idempotent: the chain is created when missing
// and flushed before the rules are appended, and the jump from INPUT is
// inserted only when absent.
func Up(runner Runner, ifaces []config.Iface) error {
	for _, tool := range []string{"iptables", "ip6tables"} {
		toolRules := filterTool(rulesOf(ifaces), tool)
		if len(toolRules) == 0 {
			continue
		}
		if err := runner.Run(tool, "-S", Chain); err != nil {
			if err := runner.Run(tool, "-N", Chain); err != nil {
				return err
			}
		}
		if err := runner.Run(tool, "-F", Chain); err != nil {
			return err
		}
		for _, r := range toolRules {
			if err := runner.Run(tool, "-A", Chain, "-s", r.src, "-p", r.proto, "-j", "ACCEPT"); err != nil {
				return err
			}
		}
		if err := runner.Run(tool, "-C", "INPUT", "-j", Chain); err != nil {
			if err := runner.Run(tool, "-I", "INPUT", "1", "-j", Chain); err != nil {
				return err
			}
		}
	}
	return nil
}

// Down removes the jump and the chain from both tools, tolerating rules that
// are already absent (for example after a reboot, when there is nothing to
// remove but ExecStop still runs).
func Down(runner Runner) error {
	for _, tool := range []string{"iptables", "ip6tables"} {
		for runner.Run(tool, "-C", "INPUT", "-j", Chain) == nil {
			if err := runner.Run(tool, "-D", "INPUT", "-j", Chain); err != nil {
				return err
			}
		}
		_ = runner.Run(tool, "-F", Chain)
		_ = runner.Run(tool, "-X", Chain)
	}
	return nil
}

func filterTool(rules []rule, tool string) []rule {
	var out []rule
	for _, r := range rules {
		if r.tool == tool {
			out = append(out, r)
		}
	}
	return out
}
