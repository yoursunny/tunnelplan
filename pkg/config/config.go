package config

import "net/netip"

// Config configures the tunnels of a network.
type Config struct {
	// Default MTU, defaults to 1420.
	MTU int `toml:"mtu"`
	// Subnet for linknets, which must be IPv6 with a minimum of /96 subnet size.
	Linknets netip.Prefix `toml:"linknets"`
	// Node configuration.
	// Each map key is two hexadecimal digits in lower case, called the "hexname" of the node.
	Nodes map[string]*Node `toml:"nodes"`
	// Internal (intra-network) tunnel configuration.
	// Each map key is four hexadecimal digits, concatenating two hexnames in ascending order.
	IntTunnels map[string]*IntTunnel `toml:"int-tunnels"`
}

// Node configures a node (host).
type Node struct {
	// Hostname.
	Hostname string `toml:"hostname"`
	// Endpoint IP addresses, may have IPv4 and IPv6.
	Endpoints []netip.Addr `toml:"endpoints"`
	// External (inter-network) tunnel configurations.
	// Each map key is the remote provider name.
	ExtTunnels map[string]*ExtTunnel `toml:"ext-tunnels"`
}

// IntTunnel configures an internal (intra-network) tunnel between exactly two nodes within the network.
type IntTunnel struct {
	// Tunnel type, one of "sit" "gre" "ip6gre", default to "ip6gre".
	Type string `toml:"type,omitempty"`
	// MTU, defaults to Config.MTU.
	MTU int `toml:"mtu,omitempty"`
	// Network interface configuration on first node.
	Netif0 *TunnelNetif `toml:"netif0,omitempty"`
	// Network interface configuration on second node.
	Netif1 *TunnelNetif `toml:"netif1,omitempty"`
}

// ExtTunnel configures an external (inter-network) tunnel to a remote endpoint outside the network.
type ExtTunnel struct {
	// Tunnel type, one of "sit" "gre" "ip6gre", required.
	Type string `toml:"type"`
	// MTU, defaults to Config.MTU.
	MTU int `toml:"mtu,omitempty"`
	// Remote endpoint IP address.
	Remote netip.Addr `toml:"remote"`
	// Network interface configuration on local node.
	Netif *TunnelNetif `toml:"netif,omitempty"`
}

// TunnelNetif configures a network interface on one side of a tunnel.
type TunnelNetif struct {
	// Customize network interface name.
	// Default for IntTunnel is tunnel type ("ip6gre" shortened to "gre") "-" opposite hexname.
	// Default for ExtTunnel is Node.ExtTunnels map key.
	Ifname string `toml:"ifname,omitempty"`
	// Local endpoint address, which must appear in Node.Endpoints.
	// Default is the first address in Node.Endpoints compatible with chosen tunnel type.
	Local netip.Addr `toml:"local,omitempty"`
	// IPv4 and IPv6 addresses.
	// All addresses are created with preferred_lft=0.
	//
	// Every IntTunnel netif implicitly has an IPv6 linknet address, formed by:
	// 1. Initial 96-bit prefix is Config.Linknets.
	// 2. Next 16-bit word is the two hexnames.
	// 3. Last 16-bit word is "0" for the first node and "1" for the second node.
	// 4. CIDR is /127.
	Addresses []netip.Prefix `toml:"addresses,omitempty"`
	// IPv4 and IPv6 routes.
	Routes []*TunnelRoute `toml:"routes,omitempty"`
}

// TunnelRoute represents a route on a tunnel network interface.
type TunnelRoute struct {
	// Destination prefix.
	To netip.Prefix `toml:"to"`
	// Next hop address, which must have same address family as To.
	// It does not need to appear on opposite node's TunnelNetif.Addresses.
	// All routes are created with on-link flag.
	//
	// When omitted, the default is:
	// 1. If To is IPv6 and this is in an IntTunnel, the opposite node's IPv6 linknet address.
	// 2. Otherwise, the first compatible address in opposite node's TunnelNetif.Addresses.
	Via netip.Addr `toml:"via,omitempty"`
}
