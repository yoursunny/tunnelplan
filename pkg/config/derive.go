package config

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
)

// Tunnel kinds.
const (
	KindSIT    = "sit"
	KindGRE    = "gre"
	KindIP6GRE = "ip6gre"
)

// ValidKind reports whether kind is a known tunnel type.
func ValidKind(kind string) bool {
	switch kind {
	case KindSIT, KindGRE, KindIP6GRE:
		return true
	}
	return false
}

// KindFamily6 reports whether tunnels of this kind run over IPv6 (true) or
// IPv4 (false): ip6gre is carried by IPv6; gre and sit are carried by IPv4.
func KindFamily6(kind string) bool {
	return kind == KindIP6GRE
}

// AddrCompatible reports whether addr can be the outer endpoint of a tunnel
// of the given kind.
func AddrCompatible(kind string, addr netip.Addr) bool {
	addr = addr.Unmap()
	if KindFamily6(kind) {
		return addr.Is6()
	}
	return addr.Is4()
}

// SelectLocal picks the local endpoint address of a tunnel of the given kind
// on a node: the explicit local address when set, otherwise the first
// endpoint of the node that is compatible with the tunnel kind.
// The returned boolean is false when no compatible endpoint exists.
func SelectLocal(node *Node, netif *TunnelNetif, kind string) (netip.Addr, bool) {
	if netif != nil && netif.Local.IsValid() {
		return netif.Local, true
	}
	for _, endpoint := range node.Endpoints {
		if AddrCompatible(kind, endpoint) {
			return endpoint, true
		}
	}
	return netip.Addr{}, false
}

// LinknetAddr derives the linknet address of one side of an internal tunnel.
// key is the four-hex-digit tunnel key, side is 0 for the first node and 1
// for the second node. The result is a /127 prefix.
func (cfg *Config) LinknetAddr(key string, side int) netip.Prefix {
	word64, _ := strconv.ParseUint(key, 16, 16)
	word := uint16(word64)
	b := cfg.Linknets.Masked().Addr().As16()
	binary.BigEndian.PutUint16(b[12:14], word)
	binary.BigEndian.PutUint16(b[14:16], uint16(side))
	return netip.PrefixFrom(netip.AddrFrom16(b), 127)
}

// NodeByHostname finds the hexname of the node whose hostname matches either
// the short hostname or the fully qualified hostname.
func (cfg *Config) NodeByHostname(hostname string) (string, *Node, bool) {
	short := hostname
	for i, r := range hostname {
		if r == '.' {
			short = hostname[:i]
			break
		}
	}
	for hexname, node := range cfg.Nodes {
		if node.Hostname == hostname || node.Hostname == short {
			return hexname, node, true
		}
	}
	return "", nil, false
}

// Iface is the fully resolved configuration of one tunnel interface on one
// node, with every default applied.
type Iface struct {
	Ifname    string
	Kind      string
	MTU       int
	Local     netip.Addr
	Remote    netip.Addr
	Linknet   netip.Prefix // valid for internal tunnels only
	Addresses []netip.Prefix
	Routes    []Route
}

// Route is a fully resolved route on a tunnel interface.
type Route struct {
	To  netip.Prefix
	Via netip.Addr
}

// Ifaces returns the resolved tunnel interfaces of the node with the given
// hexname, sorted by interface name. The config is expected to have passed
// Validate; an error is returned if a value cannot be resolved.
func (cfg *Config) Ifaces(hexname string) ([]Iface, error) {
	node, ok := cfg.Nodes[hexname]
	if !ok {
		return nil, fmt.Errorf("node %q not found", hexname)
	}
	var ifaces []Iface

	keys := make([]string, 0, len(cfg.IntTunnels))
	for key := range cfg.IntTunnels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		tun := cfg.IntTunnels[key]
		first, second := key[:2], key[2:]
		var selfSide, peerSide int
		var selfNetif, peerNetif *TunnelNetif
		var peerHex string
		switch hexname {
		case first:
			selfSide, peerSide = 0, 1
			selfNetif, peerNetif = tun.Netif0, tun.Netif1
			peerHex = second
		case second:
			selfSide, peerSide = 1, 0
			selfNetif, peerNetif = tun.Netif1, tun.Netif0
			peerHex = first
		default:
			continue
		}
		peer := cfg.Nodes[peerHex]
		local, ok := SelectLocal(node, selfNetif, tun.Type)
		if !ok {
			return nil, fmt.Errorf("tunnel %s: node %s has no %s-compatible endpoint", key, hexname, tun.Type)
		}
		remote, ok := SelectLocal(peer, peerNetif, tun.Type)
		if !ok {
			return nil, fmt.Errorf("tunnel %s: node %s has no %s-compatible endpoint", key, peerHex, tun.Type)
		}
		iface := Iface{
			Ifname:  resolvedIfname(tun.Type, selfNetif, peerHex),
			Kind:    tun.Type,
			MTU:     tun.EffectiveMTU(cfg),
			Local:   local,
			Remote:  remote,
			Linknet: cfg.LinknetAddr(key, selfSide),
		}
		if selfNetif != nil {
			iface.Addresses = selfNetif.Addresses
			for _, r := range selfNetif.Routes {
				via, err := cfg.resolveVia(key, peerSide, peerNetif, r)
				if err != nil {
					return nil, fmt.Errorf("tunnel %s: %w", key, err)
				}
				iface.Routes = append(iface.Routes, Route{To: r.To, Via: via})
			}
		}
		ifaces = append(ifaces, iface)
	}

	providers := make([]string, 0, len(node.ExtTunnels))
	for provider := range node.ExtTunnels {
		providers = append(providers, provider)
	}
	sort.Strings(providers)
	for _, provider := range providers {
		tun := node.ExtTunnels[provider]
		local, ok := SelectLocal(node, tun.Netif, tun.Type)
		if !ok {
			return nil, fmt.Errorf("external tunnel %s: node %s has no %s-compatible endpoint", provider, hexname, tun.Type)
		}
		iface := Iface{
			Ifname: resolvedExtIfname(provider, tun.Netif),
			Kind:   tun.Type,
			MTU:    tun.EffectiveMTU(cfg),
			Local:  local,
			Remote: tun.Remote,
		}
		if tun.Netif != nil {
			iface.Addresses = tun.Netif.Addresses
			for _, r := range tun.Netif.Routes {
				if !r.Via.IsValid() {
					return nil, fmt.Errorf("external tunnel %s: route to %s has no via address", provider, r.To)
				}
				iface.Routes = append(iface.Routes, Route{To: r.To, Via: r.Via})
			}
		}
		ifaces = append(ifaces, iface)
	}

	sort.Slice(ifaces, func(i, j int) bool { return ifaces[i].Ifname < ifaces[j].Ifname })
	return ifaces, nil
}

// resolveVia determines the gateway of a route on an internal tunnel
// interface, following the derivation rules of TunnelRoute.Via.
func (cfg *Config) resolveVia(key string, peerSide int, peerNetif *TunnelNetif, r *TunnelRoute) (netip.Addr, error) {
	if r.Via.IsValid() {
		return r.Via, nil
	}
	if r.To.Addr().Unmap().Is6() {
		return cfg.LinknetAddr(key, peerSide).Addr(), nil
	}
	if peerNetif != nil {
		for _, addr := range peerNetif.Addresses {
			if addr.Addr().Unmap().Is4() == r.To.Addr().Unmap().Is4() {
				return addr.Addr(), nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("route to %s: cannot derive via address, set it explicitly", r.To)
}

// resolvedIfname returns the interface name of an internal tunnel interface:
// the explicit name when set, otherwise the shortened tunnel type, a dash,
// and the opposite node's hexname.
func resolvedIfname(kind string, netif *TunnelNetif, peerHex string) string {
	if netif != nil && netif.Ifname != "" {
		return netif.Ifname
	}
	short := kind
	if short == KindIP6GRE {
		short = KindGRE
	}
	return short + "-" + peerHex
}

// resolvedExtIfname returns the interface name of an external tunnel
// interface: the explicit name when set, otherwise the provider key.
func resolvedExtIfname(provider string, netif *TunnelNetif) string {
	if netif != nil && netif.Ifname != "" {
		return netif.Ifname
	}
	return provider
}
