# Self-hosted VPN for ten users

Start with one Russian entry, one foreign exit and one personal Happ subscription per user. Entry and exit counts must scale independently. Xray and two TCP transport options are candidates for testing.

Source review, **17 November 2026**. This report records the design before deployment or network tests.

## Reading guide

| Document | Contents |
| --- | --- |
| This report | Research conclusions, protocol comparison and revisions to earlier recommendations |
| [Architecture](architecture.md) | Topology, subscriptions, failover and domestic routes |
| [Operations and pilot](operations.md) | Providers, budget, node replacement and test criteria |
| [Sources](sources.md) | Dated discussions, documentation and limits of the evidence |

## Requirements

- Support up to ten users with self-hosted servers.
- Support different residential and mobile carriers.
- Give each user one Happ import URL. Let the administrator change servers and configurations.
- Subscription updates should survive the failure of an individual VPN node.
- Reach Russian destinations from the client or a Russian entry and keep them off the foreign exit.
- Automate node provisioning and replacement without manual SSH configuration.
- Resize entries and exits independently, for example from one to three entries and back to two with one exit and stable subscription URLs.
- Treat a bot and a user management interface as optional.

The budget and client operating systems were still open at review time. The following costs and recovery times are pilot parameters.

## What the field reports establish

| Publication date | Source and observation | Design implication |
| --- | --- | --- |
| 15 November 2026 | A [net4people participant](https://github.com/net4people/bbs/issues/671#issuecomment-6893004368) reported incomplete TLS handshakes to tested Hetzner and Scaleway addresses on an ER-Telecom line in Tatarstan. Other hosts responded | Test the actual IP, path and data transfer before selecting a provider |
| 14 November 2026 | An operator reported failures with some TLS fingerprints in [Xray issue 7405](https://github.com/XTLS/Xray-core/issues/7405) | Record versions and fingerprints with each result |
| 9 November 2026 | The [Xray 26.11.9 release](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) updated the Chrome fingerprint and introduced XDRIVE | Verify capabilities of the client's embedded core |
| 8 November 2026 | A [net4people participant](https://github.com/net4people/bbs/issues/671#issuecomment-6720612072) reported restored server and SSH access | Investigate a single timeout before reprovisioning infrastructure |
| 6 November 2026 | [Happ Desktop 4.8.1](https://github.com/Happ-proxy/happ-desktop/releases/tag/4.8.1) shipped Xray 26.10.31 and Linux TUN DNS/IPv6 fixes | Test the exact client build and TUN mode |

These reports describe individual networks and developer releases. They leave the cause of the 17 November Moscow outage and the extent of data-center subnet blocking unresolved.

The [MTS discussion](https://github.com/net4people/bbs/issues/650) covers three testers. The author could not confirm access through Yandex Cloud with an active allowlist. A Russian IP or a well-known cloud brand alone cannot establish reachability in that setting.

## Diagnosing failures

| Symptom | Possible causes | Check before replacing a node |
| --- | --- | --- |
| TCP connection fails | Routing, IP/port filtering, firewall or stopped server | Test the same IP and port from another network. Inspect the provider console |
| TCP connects but TLS stalls | SNI, fingerprint, version mismatch, TLS configuration or DPI | Compare a control HTTPS service, handshake logs and versions |
| Small responses work but transfers stall | Size or duration limits, loss, MTU or a faulty test endpoint | Try several file sizes and two independent control endpoints |
| Works on Wi-Fi but fails on LTE | Different routes or filters, client behavior or TUN mode | Test the same configuration and device on both networks |
| Ordinary control sites also fail | General outage or loss of connectivity | Check basic connectivity first |

Changing transport at an unreachable address leaves the same network path. Changing IPs while keeping a configuration fault moves the fault to the new server.

## Protocols and transports

VLESS specifies the proxy protocol, XHTTP or RAW the transport, and TLS or REALITY the connection security. Record all three when comparing results.

| Option | Pilot role | Constraint |
| --- | --- | --- |
| VLESS + RAW/TCP + REALITY + Vision | First baseline over TCP/443 | Check the client, server, fingerprint and REALITY target together |
| VLESS + XHTTP + TLS | Second baseline over TCP/443 | Requires a domain and certificate. XHTTP mode affects compatibility and load |
| Hysteria2 | Optional UDP path | Cannot provide fallback when all UDP is blocked. Test inclusion in the shared JSON profile |
| AmneziaWG 3.1 | Separate experiment | Import and management through the target Happ subscription still require verification |
| XHTTP through a CDN | Possible third path | Depends on CDN reachability, proxy terms and traffic charges |
| WireGuard or OpenVPN without additional obfuscation | Internal link where the network carries it | Avoid relying on it as the only client entry |
| XDRIVE | Monitor after the initial version | Public testing, cloud backend and client version dependencies |

Xray developers [recommend XHTTP for gRPC users](https://xtls.github.io/en/config/transports/grpc.html). This does not establish how it compares with REALITY on Russian networks. Test both TCP options on the same paths and prefer the one with fewer failures.

Happ [documents Hysteria2](https://www.happ.su/main/faq/hysteria2). Hysteria distinguishes QUIC restrictions from complete UDP blocking. Happ documents Salamander. Verify Gecko support separately from experimental upstream availability. [Hysteria settings](https://v2.hysteria.network/docs/advanced/Full-Client-Config/)

The [9 November XDRIVE announcement](https://github.com/XTLS/Xray-core/pull/7352) described a Google Drive backend under public testing, matching client/server versions and possible incompatible changes. The reviewed Happ Desktop used an older core. Verify compatibility before including XDRIVE in a one-link subscription.

## Revisions after the source review

| Earlier recommendation | Revised assessment |
| --- | --- |
| Make XHTTP the primary immediately | Compare XHTTP and REALITY on identical paths first. No comparative measurements were available |
| Add a fallback subscription URL | Happ lists this under Provider ID. Verify the dependency on target clients |
| Assume Happ supports new Xray features | Check the core bundled with the client. Upgrading the server leaves the app on its own version |
| Rely on current GeoIP data | Check DNS, domains, final IPs, IPv6 and rule conflicts |
| Use S3 as a complete subscription server | Test full JSON delivery and HTTP headers with the selected storage service or an HTTP wrapper |
| Budget RUB 2,000–4,000 for four nodes | Use that range for planning. Price IPv4, traffic, taxes and replacement overlap |
| Price Hetzner CX23 at EUR 5.49 | The earlier price source returned 404. Exclude that price from verified rates |

## Initial network size

One domestic entry and one foreign exit can test the cascade, routing and subscription. Neither hop has redundancy at that size.

Add nodes according to measurements, load and budget. Retire a node by updating its dependents and allowing time for client migration while keeping the same subscription URL.

The [architecture](architecture.md) defines the resizing requirements. The [pilot plan](operations.md) describes tests. Providers, timings and mechanisms remain proposals until tested.
