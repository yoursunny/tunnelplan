package config_test

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/yoursunny/tunnelplan/pkg/config"
)

func loadExample(t *testing.T) *config.Config {
	t.Helper()
	data, err := os.ReadFile("testdata/example.toml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestExampleValidates(t *testing.T) {
	cfg := loadExample(t)
	if errs := cfg.Validate(); len(errs) > 0 {
		t.Fatalf("example config has errors: %v", errs)
	}
}

func TestIfacesC0(t *testing.T) {
	cfg := loadExample(t)
	ifaces, err := cfg.Ifaces("c0")
	if err != nil {
		t.Fatal(err)
	}
	if len(ifaces) != 3 {
		t.Fatalf("got %d ifaces, want 3: %+v", len(ifaces), ifaces)
	}
	// sorted by ifname: gre-a0, gre-b0, he
	greA0, greB0, he := ifaces[0], ifaces[1], ifaces[2]

	if greA0.Ifname != "gre-a0" || greA0.Kind != "ip6gre" {
		t.Errorf("greA0 = %s/%s", greA0.Ifname, greA0.Kind)
	}
	if want := netip.MustParsePrefix("2001:db8:a301::a0c0:1/127"); greA0.Linknet != want {
		t.Errorf("greA0.Linknet = %s, want %s", greA0.Linknet, want)
	}
	if want := netip.MustParseAddr("2001:db8:30::30"); greA0.Local != want {
		t.Errorf("greA0.Local = %s, want %s", greA0.Local, want)
	}
	if want := netip.MustParseAddr("2001:db8:10::10"); greA0.Remote != want {
		t.Errorf("greA0.Remote = %s, want %s", greA0.Remote, want)
	}
	if len(greA0.Addresses) != 1 || greA0.Addresses[0] != netip.MustParsePrefix("198.51.100.2/30") {
		t.Errorf("greA0.Addresses = %v", greA0.Addresses)
	}
	if len(greA0.Routes) != 1 || greA0.Routes[0].To != netip.MustParsePrefix("0.0.0.0/0") ||
		greA0.Routes[0].Via != netip.MustParseAddr("198.51.100.1") {
		t.Errorf("greA0.Routes = %v, want 0.0.0.0/0 via 198.51.100.1 (derived from opposite netif)", greA0.Routes)
	}

	if greB0.Ifname != "gre-b0" || greB0.Linknet != netip.MustParsePrefix("2001:db8:a301::b0c0:1/127") {
		t.Errorf("greB0 = %+v", greB0)
	}

	if he.Ifname != "he" || he.Kind != "sit" {
		t.Errorf("he = %s/%s", he.Ifname, he.Kind)
	}
	if he.Local != netip.MustParseAddr("192.0.2.30") || he.Remote != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("he endpoints = %s -> %s", he.Local, he.Remote)
	}
	if len(he.Routes) != 1 || he.Routes[0].Via != netip.MustParseAddr("2001:db8:ff::1") {
		t.Errorf("he.Routes = %v", he.Routes)
	}
	for _, iface := range ifaces {
		if iface.MTU != 1420 {
			t.Errorf("%s MTU = %d, want default 1420", iface.Ifname, iface.MTU)
		}
	}
}

func TestIfacesB0DefaultRouteViaLinknet(t *testing.T) {
	cfg := loadExample(t)
	ifaces, err := cfg.Ifaces("b0")
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Ifname == "gre-a0" {
			if len(iface.Routes) != 1 || iface.Routes[0].To != netip.MustParsePrefix("::/0") ||
				iface.Routes[0].Via != netip.MustParseAddr("2001:db8:a301::a0b0:0") {
				t.Errorf("gre-a0 routes = %v, want ::/0 via a0 linknet address", iface.Routes)
			}
			return
		}
	}
	t.Fatal("gre-a0 not found on b0")
}

func TestValidateErrors(t *testing.T) {
	cases := map[string]struct {
		doc  string
		want string
	}{
		"sit on IPv6-only node": {
			doc: `
linknets = "2001:db8:a301::/48"
[nodes.a0]
hostname = "vps0"
endpoints = ["192.0.2.10", "2001:db8:10::10"]
[nodes.b0]
hostname = "box0"
endpoints = ["2001:db8:20::20"]
[int-tunnels.a0b0]
type = "sit"
`,
			want: "no endpoint compatible with tunnel type sit",
		},
		"key not ascending": {
			doc: `
linknets = "2001:db8:a301::/48"
[nodes.a0]
hostname = "vps0"
endpoints = ["2001:db8:10::10"]
[nodes.b0]
hostname = "box0"
endpoints = ["2001:db8:20::20"]
[int-tunnels.b0a0]
`,
			want: "ascending",
		},
		"external route without via": {
			doc: `
linknets = "2001:db8:a301::/48"
[nodes.c0]
hostname = "ixp0"
endpoints = ["192.0.2.30"]
[nodes.c0.ext-tunnels.he]
type = "sit"
remote = "192.0.2.1"
[nodes.c0.ext-tunnels.he.netif]
routes = [{ to = "2001:db8:ee::/48" }]
`,
			want: "explicit via",
		},
		"duplicated linknet address": {
			doc: `
linknets = "2001:db8:a301::/48"
[nodes.a0]
hostname = "vps0"
endpoints = ["2001:db8:10::10"]
[nodes.b0]
hostname = "box0"
endpoints = ["2001:db8:20::20"]
[int-tunnels.a0b0]
[int-tunnels.a0b0.netif0]
addresses = ["2001:db8:a301::a0b0:0/127"]
`,
			want: "duplicates the implicit linknet address",
		},
		"route via family mismatch": {
			doc: `
linknets = "2001:db8:a301::/48"
[nodes.a0]
hostname = "vps0"
endpoints = ["2001:db8:10::10"]
[nodes.b0]
hostname = "box0"
endpoints = ["2001:db8:20::20"]
[int-tunnels.a0b0]
[int-tunnels.a0b0.netif0]
routes = [{ to = "192.0.2.0/24", via = "2001:db8::1" }]
`,
			want: "other address family",
		},
		"ifname collision": {
			doc: `
linknets = "2001:db8:a301::/48"
[nodes.a0]
hostname = "vps0"
endpoints = ["2001:db8:10::10"]
[nodes.b0]
hostname = "box0"
endpoints = ["2001:db8:20::20"]
[nodes.c0]
hostname = "ixp0"
endpoints = ["2001:db8:30::30"]
[int-tunnels.a0b0]
[int-tunnels.a0b0.netif0]
ifname = "tun0"
[int-tunnels.a0c0]
[int-tunnels.a0c0.netif0]
ifname = "tun0"
`,
			want: "is used by both",
		},
		"unspecified endpoint": {
			doc: `
linknets = "2001:db8:a301::/48"
[nodes.a0]
hostname = "vps0"
endpoints = ["0.0.0.0"]
`,
			want: "unspecified address",
		},
		"multicast external remote": {
			doc: `
linknets = "2001:db8:a301::/48"
[nodes.c0]
hostname = "ixp0"
endpoints = ["192.0.2.30"]
[nodes.c0.ext-tunnels.he]
type = "sit"
remote = "224.0.0.1"
`,
			want: "multicast address",
		},
		"address collision across tunnels": {
			doc: `
linknets = "2001:db8:a301::/48"
[nodes.a0]
hostname = "vps0"
endpoints = ["2001:db8:10::10"]
[nodes.b0]
hostname = "box0"
endpoints = ["2001:db8:20::20"]
[nodes.c0]
hostname = "ixp0"
endpoints = ["2001:db8:30::30"]
[int-tunnels.a0b0]
[int-tunnels.a0b0.netif0]
addresses = ["2001:db8:99::1/64"]
[int-tunnels.a0c0]
[int-tunnels.a0c0.netif0]
addresses = ["2001:db8:99::1/64"]
`,
			want: "is assigned by both",
		},
		"address collides with other tunnel linknet": {
			doc: `
linknets = "2001:db8:a301::/48"
[nodes.a0]
hostname = "vps0"
endpoints = ["2001:db8:10::10"]
[nodes.b0]
hostname = "box0"
endpoints = ["2001:db8:20::20"]
[nodes.c0]
hostname = "ixp0"
endpoints = ["2001:db8:30::30"]
[int-tunnels.a0b0]
[int-tunnels.a0c0]
[int-tunnels.a0c0.netif0]
addresses = ["2001:db8:a301::a0b0:0/127"]
`,
			want: "is assigned by both",
		},
		"mtu below IPv6 minimum": {
			doc: `
linknets = "2001:db8:a301::/48"
mtu = 1200
[nodes.a0]
hostname = "vps0"
endpoints = ["2001:db8:10::10"]
[nodes.b0]
hostname = "box0"
endpoints = ["2001:db8:20::20"]
[int-tunnels.a0b0]
`,
			want: "below the IPv6 minimum",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := config.Load([]byte(tc.doc))
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			errs := cfg.Validate()
			if len(errs) == 0 {
				t.Fatalf("no errors, want one containing %q", tc.want)
			}
			for _, err := range errs {
				if strings.Contains(err.Error(), tc.want) {
					return
				}
			}
			t.Fatalf("errors %v do not contain %q", errs, tc.want)
		})
	}
}

func TestLoadRejectsUnknownKey(t *testing.T) {
	_, err := config.Load([]byte("linknets = \"2001:db8::/48\"\nbogus = 1\n"))
	if err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("err = %v, want unknown key error", err)
	}
}

func TestGREtunnel(t *testing.T) {
	cfg, err := config.Load([]byte(`
linknets = "2001:db8:a301::/48"
[nodes.a0]
hostname = "vps0"
endpoints = ["192.0.2.10", "2001:db8:10::10"]
[nodes.b0]
hostname = "box0"
endpoints = ["192.0.2.20"]
[int-tunnels.a0b0]
type = "gre"
`))
	if err != nil {
		t.Fatal(err)
	}
	if errs := cfg.Validate(); len(errs) > 0 {
		t.Fatalf("gre config has errors: %v", errs)
	}
	ifaces, err := cfg.Ifaces("a0")
	if err != nil {
		t.Fatal(err)
	}
	if len(ifaces) != 1 {
		t.Fatalf("got %d ifaces, want 1", len(ifaces))
	}
	iface := ifaces[0]
	if iface.Kind != "gre" || iface.Ifname != "gre-b0" {
		t.Errorf("iface = %s/%s, want gre/gre-b0", iface.Kind, iface.Ifname)
	}
	if iface.Local != netip.MustParseAddr("192.0.2.10") || iface.Remote != netip.MustParseAddr("192.0.2.20") {
		t.Errorf("endpoints = %s -> %s, want IPv4 endpoints", iface.Local, iface.Remote)
	}
	if iface.Linknet != netip.MustParsePrefix("2001:db8:a301::a0b0:0/127") {
		t.Errorf("linknet = %s, want the derived /127 even on a gre tunnel", iface.Linknet)
	}
}

func TestLocalCheck(t *testing.T) {
	cfg := loadExample(t)
	addrs := map[netip.Addr]bool{netip.MustParseAddr("2001:db8:20::20"): true}
	if errs := cfg.LocalCheck("box0", addrs); len(errs) > 0 {
		t.Fatalf("box0 local check: %v", errs)
	}
	if errs := cfg.LocalCheck("ixp0", addrs); len(errs) == 0 {
		t.Fatal("ixp0 local check passed with box0's addresses")
	}
	if errs := cfg.LocalCheck("nosuchhost", addrs); len(errs) == 0 {
		t.Fatal("unknown hostname passed local check")
	}
}
