# Changelog

See [GitHub Releases](https://github.com/grenition/vpnctl/releases) for published packages. Dates for versions 0.1.0 and 0.1.1 record when the local builds were prepared.

## v0.1.3 (2026-12-30)

### Fix

- **cli**: prevent accidental reuse of state across networks

## v0.1.2 (2026-11-28)

### Fix

- **publication**: give WebSocket tunnels enough worker connections

## v0.1.1 (2026-11-20)

### Fixes

- The entry handles ordinary UDP and TCP DNS requests on port 53 to the resolver addresses advertised in Happ subscriptions. It resolves IPv4 through the configured DNS-over-HTTPS servers using the network's routing policy, reducing lookup latency on the WebSocket profile.
- With IPv6 blocked, the DNS handler returns a successful empty response to AAAA queries for permitted domains so clients can proceed with IPv4.

### Upgrade

Install CLI 0.1.1 on the management computer, run `vpnctl apply` from the existing network directory, then verify egress with `vpnctl check`. Restarting Xray to activate a changed configuration may interrupt connections. Happ users can keep their profiles and subscription URLs.

## v0.1.0 (2026-11-20)

### Features

- Configure a cascade of two Ubuntu servers with `network.toml` and `vpnctl apply`. The default routes Russian destinations through the entry and other public IPv4 traffic through the exit.
- Issue individual HTTPS subscriptions for Happ. Check SSH connectivity, VPN service status and observed egress with `vpnctl check`.
