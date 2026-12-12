# tunnelplan

## Motivation

The tunnels among the servers have been "quite messed up" since I grew beyond 10 servers.
Main use case is for the tunnels between BGP nodes, but tunnels are also used to share the IPv4 via NAT to IPv6-only servers, route an IPv6 subnet to IPv4-only servers, etc.
Existing setup is like this:

* The preferred tunnel type is **ip6gre**, if both ends have IPv6.
* If the tunnel must be created over IPv4, I usually use **sit** tunnel type.
* I have designated `2a0a:6040:a301::/48` as linknets.
  * Each side gets an address like this `2a0a:6040:a301::XXYY:Z/127`.
  * *XX* is `a0`~`a9` for vpsN, `b0`~`b9` for boxN, `c0`~`c9` for ixpN.
  * *YY* has the same format and must be greater than *XX*.
  * *Z* is `0` for the machine corresponding to *XX* and `1` for the machine corresponding to *YY*.
* Tunnel endpoint netif is named after the tunnel type and the opposite node's hex identifier, e.g. `gre-a1` is an ip6gre tunnel to node `a1`.
* Some tunnels have static routes, for providing IPv4 NAT connectivity to IPv6-only node or providing IPv6 subnet to IPv4-only node.
* There are also tunnels to external providers such as Hurricane Electric and ixFabric.

tunnelplan centralizes all these tunnels into a single file and derives the configuration from there.
All runtime state is derived from the file at boot: if a tunnel is removed from the file and the machine reboots, no trace of the tunnel remains.

## The workflow

1. Hand-write a **tunnelplan.toml** file and upload to `/etc/tunnelplan.toml` on every server.
2. An early systemd unit, `tunnelplan-generate`, reads `/etc/tunnelplan.toml`, picks what's relevant to the current machine based on `hostname -s`, and then generates `.netdev` and `.network` files for networkd in `/run/systemd/network` (disappear upon reboot).
3. A late systemd unit, `tunnelplan-firewall`, reads `/etc/tunnelplan.toml` again and inserts rules into iptables, to permit the traffic.

## What goes into tunnelplan.toml?

* The tunnel endpoint address for each KVM server:
  * It's possible to have both IPv4 and IPv6 addresses.
* What tunnels should be created:
  * Tunnel type can be specified explicitly, with ip6gre being the default.
  * Only one tunnel may be created between a pair of nodes.
  * It is an error to request a tunnel type without an endpoint in compatible address family.
* What routes should be inserted onto the tunnel network interface:
  * The firewall rules for these routes are still configured manually.

The configuration schema is defined in [pkg/config/config.go](pkg/config/config.go); an annotated example with documentation prefixes is in [pkg/config/testdata/example.toml](pkg/config/testdata/example.toml).

## Commands

The program is a single binary `/usr/local/bin/tunnelplan` that accepts a subcommand / action verb, followed by additional parameters if needed.

### check

**tunnelplan check FILE** (non-sudo) checks the file for consistency; *FILE* could be `-` for stdin.
It flags issues such as creating an SIT tunnel on an IPv6-only node.
This check is a pure function of the file, so it can run on a laptop before deployment.

**tunnelplan check --local FILE** (non-sudo) also checks that the local machine is one of the nodes mentioned in the file and it has all the endpoint addresses.

**tunnelplan check --apply FILE** (needs sudo) replaces `/etc/tunnelplan.toml` if the file passes checks.
It implies `--local`.
The replacement is atomic: the new file is written to a temporary file in `/etc` and renamed over the target.

### generate

`/etc/systemd/system/tunnelplan-generate.service` calls **tunnelplan generate**, which writes `/run/systemd/network/tunnelplan-*.netdev` and `/run/systemd/network/tunnelplan-*.network` for the tunnel interfaces.
If the current hostname matches nothing in `tunnelplan.toml`, this service unit fails but does not prevent the system from booting.

To facilitate debugging, this command accepts optional flags:

* `--config FILE`: path to `tunnelplan.toml`
* `--networkd DIR`: output folder
* `--dry-run`: print name and contents of each generated file without writing to files

Every tunnel address is generated with `PreferredLifetime=0`: tunnel addresses are endpoints for sessions that bind to them explicitly (such as BGP), and must not be picked as the source address of unrelated traffic.
Every route is generated with `GatewayOnLink=yes`.

### firewall

`/etc/systemd/system/tunnelplan-firewall.service` calls **tunnelplan firewall up** upon start and **tunnelplan firewall down** upon stop, which inserts and deletes iptables rules.
The rules live in a dedicated `TUNNELPLAN` chain jumped to from `INPUT`, so they coexist with ufw's own chains and disappear with the chain.
Initially, the iptables rules only allow the remote tunnel endpoint to send traffic to the local machine, and do not deal with traffic inside the tunnel.

To facilitate debugging, this command accepts optional flags:

* `--config FILE`: path to `tunnelplan.toml`
* `--dry-run`: print each iptables/ip6tables command without executing

To prevent vulnerability, this command does not execute arbitrary non-structured commands from `tunnelplan.toml` as root.
If necessary, arbitrary non-structured commands could be placed in a systemd drop-in unit as `ExecStartPost=` and `ExecStopPre=`.

## Build and install

```bash
CGO_ENABLED=0 go build -o /usr/local/bin/tunnelplan .
cp systemd/tunnelplan-generate.service systemd/tunnelplan-firewall.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable tunnelplan-generate.service tunnelplan-firewall.service
```

Then reboot. `tunnelplan-generate` runs in sysinit, ordered before `systemd-networkd`, so the generated files exist when networkd first reads its configuration.
`networkctl reload` does not create new netdevs, so it cannot substitute for the reboot after first install or after adding a tunnel.
