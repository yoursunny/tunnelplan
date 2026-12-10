package firewall_test

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/yoursunny/tunnelplan/pkg/config"
	"github.com/yoursunny/tunnelplan/pkg/firewall"
)

func loadC0Ifaces(t *testing.T) []config.Iface {
	t.Helper()
	data, err := os.ReadFile("../config/testdata/example.toml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	ifaces, err := cfg.Ifaces("c0")
	if err != nil {
		t.Fatal(err)
	}
	return ifaces
}

func TestUpCommands(t *testing.T) {
	got := firewall.UpCommands(loadC0Ifaces(t))
	want := []string{
		"iptables -N TUNNELPLAN",
		"iptables -F TUNNELPLAN",
		"iptables -A TUNNELPLAN -s 192.0.2.1 -p ipv6 -j ACCEPT",
		"iptables -I INPUT 1 -j TUNNELPLAN",
		"ip6tables -N TUNNELPLAN",
		"ip6tables -F TUNNELPLAN",
		"ip6tables -A TUNNELPLAN -s 2001:db8:10::10 -p gre -j ACCEPT",
		"ip6tables -A TUNNELPLAN -s 2001:db8:20::20 -p gre -j ACCEPT",
		"ip6tables -I INPUT 1 -j TUNNELPLAN",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("UpCommands:\n got %q\nwant %q", got, want)
	}
}

func TestUpCommandsGRE(t *testing.T) {
	cfg, err := config.Load([]byte(`
linknets = "2001:db8:a301::/48"
[nodes.a0]
hostname = "vps0"
endpoints = ["192.0.2.10"]
[nodes.b0]
hostname = "box0"
endpoints = ["192.0.2.20"]
[int-tunnels.a0b0]
type = "gre"
`))
	if err != nil {
		t.Fatal(err)
	}
	ifaces, err := cfg.Ifaces("a0")
	if err != nil {
		t.Fatal(err)
	}
	got := firewall.UpCommands(ifaces)
	want := []string{
		"iptables -N TUNNELPLAN",
		"iptables -F TUNNELPLAN",
		"iptables -A TUNNELPLAN -s 192.0.2.20 -p gre -j ACCEPT",
		"iptables -I INPUT 1 -j TUNNELPLAN",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("UpCommands(gre):\n got %q\nwant %q", got, want)
	}
}

type recordingRunner struct {
	calls   []string
	failOn  map[string]bool
	ranOnce map[string]bool
}

func (r *recordingRunner) Run(name string, args ...string) error {
	call := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, call)
	if r.failOn[call] {
		return errors.New("simulated failure")
	}
	// -C succeeds only after the matching -I has run
	if strings.Contains(call, " -C INPUT ") && !r.ranOnce[strings.Replace(call, " -C ", " -I ", 1)] {
		return errors.New("no such rule")
	}
	r.ranOnce[call] = true
	return nil
}

func TestUpIsIdempotent(t *testing.T) {
	runner := &recordingRunner{
		failOn:  map[string]bool{"ip6tables -S TUNNELPLAN": true, "iptables -S TUNNELPLAN": true},
		ranOnce: map[string]bool{},
	}
	ifaces := loadC0Ifaces(t)
	if err := firewall.Up(runner, ifaces); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(runner.calls, "\n")
	for _, want := range []string{
		"iptables -N TUNNELPLAN",
		"iptables -A TUNNELPLAN -s 192.0.2.1 -p ipv6 -j ACCEPT",
		"iptables -I INPUT 1 -j TUNNELPLAN",
		"ip6tables -A TUNNELPLAN -s 2001:db8:10::10 -p gre -j ACCEPT",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %q in:\n%s", want, joined)
		}
	}
	// a second Up against the now-existing chain must not fail or duplicate the jump
	runner2 := &recordingRunner{failOn: map[string]bool{}, ranOnce: map[string]bool{}}
	// simulate: chain exists (-S ok), jump exists (pretend -I already ran by marking -C target)
	runner2.ranOnce["iptables -I INPUT -j TUNNELPLAN"] = true
	runner2.ranOnce["ip6tables -I INPUT -j TUNNELPLAN"] = true
	if err := firewall.Up(runner2, ifaces); err != nil {
		t.Fatal(err)
	}
	for _, call := range runner2.calls {
		if strings.Contains(call, " -I INPUT ") {
			t.Errorf("duplicate jump inserted: %s", call)
		}
	}
}

func TestDownToleratesAbsence(t *testing.T) {
	runner := &recordingRunner{
		failOn:  map[string]bool{},
		ranOnce: map[string]bool{},
	}
	// every -C fails (nothing installed): Down must still succeed
	runner.failOn = map[string]bool{}
	if err := firewall.Down(runner); err != nil {
		t.Fatal(err)
	}
}
