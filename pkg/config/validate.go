package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
)

var (
	hexnameRegexp = regexp.MustCompile(`^[0-9a-f]{2}$`)
	tunKeyRegexp  = regexp.MustCompile(`^[0-9a-f]{4}$`)
	ifnameRegexp  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
)

// Validate checks the whole topology for consistency and returns every
// problem found. It is a pure function of the config: it does not inspect
// the local machine, so it can run on a laptop before deployment.
func (cfg *Config) Validate() []error {
	v := &validator{cfg: cfg}

	if !cfg.Linknets.IsValid() {
		v.errorf("linknets: missing or invalid prefix")
	} else {
		addr := cfg.Linknets.Addr()
		if !addr.Is6() || addr.Is4In6() {
			v.errorf("linknets: %s is not an IPv6 prefix", cfg.Linknets)
		}
		if cfg.Linknets.Bits() > 96 {
			v.errorf("linknets: %s is smaller than a /96, linknet addresses do not fit", cfg.Linknets)
		}
		if cfg.Linknets != cfg.Linknets.Masked() {
			v.errorf("linknets: %s has bits set beyond the prefix, use %s", cfg.Linknets, cfg.Linknets.Masked())
		}
	}
	if cfg.MTU < 0 {
		v.errorf("mtu: %d is negative", cfg.MTU)
	}
	if len(cfg.Nodes) == 0 {
		v.errorf("nodes: no nodes defined")
	}

	hostnames := map[string]string{}
	for _, hexname := range sortedKeys(cfg.Nodes) {
		node := cfg.Nodes[hexname]
		if !hexnameRegexp.MatchString(hexname) {
			v.errorf("nodes: key %q is not a two-digit lowercase hexname", hexname)
		}
		if node.Hostname == "" {
			v.errorf("node %s: hostname is empty", hexname)
		} else if prev, dup := hostnames[node.Hostname]; dup {
			v.errorf("node %s: hostname %q is also used by node %s", hexname, node.Hostname, prev)
		} else {
			hostnames[node.Hostname] = hexname
		}
		seen := map[netip.Addr]bool{}
		for _, endpoint := range node.Endpoints {
			if endpoint.Is4In6() {
				v.errorf("node %s: endpoint %s is an IPv4-in-IPv6 address, write it as IPv4", hexname, endpoint)
			}
			v.checkEndpoint(fmt.Sprintf("node %s endpoint", hexname), endpoint)
			if seen[endpoint.Unmap()] {
				v.errorf("node %s: endpoint %s is listed twice", hexname, endpoint)
			}
			seen[endpoint.Unmap()] = true
		}
	}

	// ifname ownership per node, for collision detection
	ifnames := map[string]map[string]string{}
	claimIfname := func(hexname, ifname, owner string) {
		if !validIfname(ifname) {
			v.errorf("%s: interface name %q is invalid (max 15 chars, no spaces or slashes)", owner, ifname)
			return
		}
		m := ifnames[hexname]
		if m == nil {
			m = map[string]string{}
			ifnames[hexname] = m
		}
		if prev, dup := m[ifname]; dup {
			v.errorf("node %s: interface name %q is used by both %s and %s", hexname, ifname, prev, owner)
		} else {
			m[ifname] = owner
		}
	}

	for _, key := range sortedKeys(cfg.IntTunnels) {
		tun := cfg.IntTunnels[key]
		owner := "tunnel " + key
		if !tunKeyRegexp.MatchString(key) {
			v.errorf("int-tunnels: key %q is not four lowercase hex digits", key)
			continue
		}
		first, second := key[:2], key[2:]
		if first >= second {
			v.errorf("tunnel %s: hexnames must be in ascending order", key)
		}
		firstNode, ok1 := cfg.Nodes[first]
		secondNode, ok2 := cfg.Nodes[second]
		if !ok1 {
			v.errorf("tunnel %s: node %s is not defined", key, first)
		}
		if !ok2 {
			v.errorf("tunnel %s: node %s is not defined", key, second)
		}
		if !ValidKind(tun.Type) {
			v.errorf("tunnel %s: unknown type %q", key, tun.Type)
		}
		v.checkMTU(owner, tun.Type, tun.EffectiveMTU(cfg))
		if !ok1 || !ok2 || !ValidKind(tun.Type) {
			continue
		}
		claimIfname(first, resolvedIfname(tun.Type, tun.Netif0, second), owner)
		claimIfname(second, resolvedIfname(tun.Type, tun.Netif1, first), owner)
		v.checkNetif(owner+" netif0", key, 0, firstNode, tun.Netif0, tun.Type)
		v.checkNetif(owner+" netif1", key, 1, secondNode, tun.Netif1, tun.Type)
		v.checkRoutes(owner, key, 0, tun.Netif0, tun.Netif1)
		v.checkRoutes(owner, key, 1, tun.Netif1, tun.Netif0)
	}

	for _, hexname := range sortedKeys(cfg.Nodes) {
		node := cfg.Nodes[hexname]
		for _, provider := range sortedKeys(node.ExtTunnels) {
			tun := node.ExtTunnels[provider]
			owner := fmt.Sprintf("node %s external tunnel %s", hexname, provider)
			if tun.Type == "" {
				v.errorf("%s: type is required", owner)
			} else if !ValidKind(tun.Type) {
				v.errorf("%s: unknown type %q", owner, tun.Type)
			}
			v.checkMTU(owner, tun.Type, tun.EffectiveMTU(cfg))
			if !tun.Remote.IsValid() {
				v.errorf("%s: remote endpoint is missing", owner)
			} else if tun.Remote.Is4In6() {
				v.errorf("%s: remote endpoint %s is an IPv4-in-IPv6 address, write it as IPv4", owner, tun.Remote)
			} else {
				v.checkEndpoint(owner+" remote endpoint", tun.Remote)
			}
			if tun.Remote.IsValid() && ValidKind(tun.Type) && !AddrCompatible(tun.Type, tun.Remote) {
				v.errorf("%s: remote endpoint %s is incompatible with tunnel type %s", owner, tun.Remote, tun.Type)
			}
			claimIfname(hexname, resolvedExtIfname(provider, tun.Netif), owner)
			if ValidKind(tun.Type) {
				v.checkNetif(owner, "", 0, node, tun.Netif, tun.Type)
			}
			if tun.Netif != nil {
				for _, r := range tun.Netif.Routes {
					v.checkRoute(owner, r)
					if !r.Via.IsValid() {
						v.errorf("%s: route to %s needs an explicit via address (an external tunnel has no opposite netif to derive it from)", owner, r.To)
					}
				}
			}
		}
	}

	v.checkNodeAddresses()
	return v.errs
}

// checkNodeAddresses verifies that no address is assigned twice on the same
// node across all of its tunnel interfaces, counting the implicit linknet
// addresses. A duplicate would only surface when networkd tries to add the
// address a second time. (The case of an address duplicating its own
// tunnel's linknet is reported by checkNetif and skipped here.)
func (v *validator) checkNodeAddresses() {
	claimed := map[string]map[netip.Addr]string{}
	claim := func(hexname string, addr netip.Addr, owner string) {
		m := claimed[hexname]
		if m == nil {
			m = map[netip.Addr]string{}
			claimed[hexname] = m
		}
		if prev, dup := m[addr]; dup {
			v.errorf("node %s: address %s is assigned by both %s and %s", hexname, addr, prev, owner)
		} else {
			m[addr] = owner
		}
	}
	for _, key := range sortedKeys(v.cfg.IntTunnels) {
		if !tunKeyRegexp.MatchString(key) {
			continue
		}
		tun := v.cfg.IntTunnels[key]
		for side, netif := range []*TunnelNetif{tun.Netif0, tun.Netif1} {
			hexname := key[side*2 : side*2+2]
			owner := fmt.Sprintf("tunnel %s netif%d", key, side)
			linknet := v.cfg.LinknetAddr(key, side)
			claim(hexname, linknet.Addr(), owner+" (linknet)")
			if netif == nil {
				continue
			}
			for _, addr := range netif.Addresses {
				if addr == linknet {
					continue
				}
				claim(hexname, addr.Addr().Unmap(), owner)
			}
		}
	}
	for _, hexname := range sortedKeys(v.cfg.Nodes) {
		node := v.cfg.Nodes[hexname]
		for _, provider := range sortedKeys(node.ExtTunnels) {
			tun := node.ExtTunnels[provider]
			if tun.Netif == nil {
				continue
			}
			owner := fmt.Sprintf("external tunnel %s", provider)
			for _, addr := range tun.Netif.Addresses {
				claim(hexname, addr.Addr().Unmap(), owner)
			}
		}
	}
}

func validIfname(name string) bool {
	return len(name) >= 1 && len(name) <= 15 && ifnameRegexp.MatchString(name)
}

type validator struct {
	cfg  *Config
	errs []error
}

func (v *validator) errorf(format string, args ...any) {
	v.errs = append(v.errs, fmt.Errorf(format, args...))
}

// checkMTU enforces the minimum MTU of the traffic a tunnel kind carries:
// sit and ip6gre carry IPv6 (minimum 1280), gre is used for IPv4 (minimum 576).
func (v *validator) checkMTU(owner, kind string, mtu int) {
	if mtu < 0 {
		v.errorf("%s: mtu %d is negative", owner, mtu)
		return
	}
	switch kind {
	case KindSIT, KindIP6GRE:
		if mtu < 1280 {
			v.errorf("%s: mtu %d is below the IPv6 minimum of 1280", owner, mtu)
		}
	case KindGRE:
		if mtu < 576 {
			v.errorf("%s: mtu %d is below 576", owner, mtu)
		}
	}
}

// checkNetif validates one side of a tunnel: local endpoint selection,
// addresses, and the shape of its routes. key is empty for external tunnels.
func (v *validator) checkNetif(owner, key string, side int, node *Node, netif *TunnelNetif, kind string) {
	if netif != nil && netif.Local.IsValid() {
		found := false
		for _, endpoint := range node.Endpoints {
			if endpoint.Unmap() == netif.Local.Unmap() {
				found = true
			}
		}
		if !found {
			v.errorf("%s: local endpoint %s is not in the node's endpoint list", owner, netif.Local)
		}
		if !AddrCompatible(kind, netif.Local) {
			v.errorf("%s: local endpoint %s is incompatible with tunnel type %s", owner, netif.Local, kind)
		}
	} else if _, ok := SelectLocal(node, netif, kind); !ok {
		v.errorf("%s: node has no endpoint compatible with tunnel type %s", owner, kind)
	}
	if netif == nil {
		return
	}
	seen := map[netip.Addr]bool{}
	for _, addr := range netif.Addresses {
		if addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() {
			v.errorf("%s: address %s cannot be assigned to an interface", owner, addr)
		}
		if key != "" && addr == v.cfg.LinknetAddr(key, side) {
			v.errorf("%s: address %s duplicates the implicit linknet address, remove it", owner, addr)
		}
		if seen[addr.Addr().Unmap()] {
			v.errorf("%s: address %s is listed twice", owner, addr)
		}
		seen[addr.Addr().Unmap()] = true
	}
	for _, r := range netif.Routes {
		v.checkRoute(owner, r)
	}
}

// checkRoutes validates route gateway derivation for one side of an
// internal tunnel against the opposite side's netif.
func (v *validator) checkRoutes(owner, key string, selfSide int, netif, peerNetif *TunnelNetif) {
	if netif == nil {
		return
	}
	for _, r := range netif.Routes {
		if r.Via.IsValid() {
			continue
		}
		if _, err := v.cfg.resolveVia(key, 1-selfSide, peerNetif, r); err != nil {
			v.errorf("%s: %v", owner, err)
		}
	}
}

func (v *validator) checkRoute(owner string, r *TunnelRoute) {
	if !r.To.IsValid() {
		v.errorf("%s: route has an invalid destination", owner)
		return
	}
	if r.Via.IsValid() {
		v.checkEndpoint(fmt.Sprintf("%s route to %s gateway", owner, r.To), r.Via)
		if r.Via.Unmap().Is4() != r.To.Addr().Unmap().Is4() {
			v.errorf("%s: route to %s has a gateway %s of the other address family", owner, r.To, r.Via)
		}
	}
}

// checkEndpoint rejects addresses that can never be a tunnel endpoint or
// gateway: unspecified, multicast, and loopback addresses. Without these
// checks, a placeholder such as 0.0.0.0 in a hand-written file would pass
// validation and only fail when networkd tries to build the tunnel.
func (v *validator) checkEndpoint(owner string, addr netip.Addr) {
	switch {
	case addr.IsUnspecified():
		v.errorf("%s: %s is the unspecified address", owner, addr)
	case addr.IsMulticast():
		v.errorf("%s: %s is a multicast address", owner, addr)
	case addr.IsLoopback():
		v.errorf("%s: %s is a loopback address", owner, addr)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// LocalCheck verifies that the machine with the given hostname is a node in
// the config and that it holds every endpoint address of that node.
// localAddrs is the set of addresses assigned to local interfaces.
func (cfg *Config) LocalCheck(hostname string, localAddrs map[netip.Addr]bool) []error {
	hexname, node, ok := cfg.NodeByHostname(hostname)
	if !ok {
		return []error{fmt.Errorf("this machine (hostname %q) is not a node in the file", hostname)}
	}
	var errs []error
	for _, endpoint := range node.Endpoints {
		if !localAddrs[endpoint.Unmap()] {
			errs = append(errs, fmt.Errorf("node %s (%s): endpoint address %s is not assigned on this machine", hexname, node.Hostname, endpoint))
		}
	}
	return errs
}

// Describe summarizes the topology in one line, for check output.
func (cfg *Config) Describe() string {
	ext := 0
	for _, node := range cfg.Nodes {
		ext += len(node.ExtTunnels)
	}
	return fmt.Sprintf("%d nodes, %d internal tunnels, %d external tunnels", len(cfg.Nodes), len(cfg.IntTunnels), ext)
}
