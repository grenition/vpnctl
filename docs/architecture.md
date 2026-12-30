# VPN architecture and subscription delivery

The default setup uses two servers. The entry also hosts HTTPS subscriptions. You choose both locations. The pilot assumes a Russian entry and a foreign exit. See the [two-server setup guide](../README.md) and the [full TOML example](../lab/routed.example.toml) for individual node and route declarations.

The [November 2026 research report](research.md) records the original pilot design, including independent subscription mirrors and alternative transports. Those options require further testing.

## Network topology

```mermaid
flowchart LR
    C[Happ]
    R[Russian entries]
    E[Foreign exits]
    RU[Russian destinations]
    WEB[Foreign destinations]
    C --> R
    C -.->|full Xray profile| RU
    R -->|configured service connections| E
    R -->|domestic egress| RU
    E --> WEB
```

Each entry receives a list of permitted exits. It terminates the client proxy connection and routes each destination before forwarding traffic to an exit. The cascade changes the network path and egress IP and assumes ordinary VPS connectivity, with no dedicated international L2 circuit or filtering exemption.

The default client profile uses VLESS over WebSocket and TLS on the entry's HTTPS subscription port. Nginx passes the WebSocket connection to a separate Xray listener on loopback. The entry reaches its exit over VLESS with RAW/TCP and REALITY. The full Xray profile uses RAW/TCP and REALITY for its client connections.

Choose different providers and autonomous systems (ASNs) for redundant nodes. Two brands belonging to one reseller can share a point of failure.

For the proposed REALITY and XHTTP comparison, test the transports in sequence or use separate nodes. To run both simultaneously on TCP/443 at one site, use separate IPs or a verified connection dispatcher. Using one node per transport offers a backup via the other transport. Two independent instances of each require extra addresses or components.

## Components

| Component | Role | Failure behavior |
| --- | --- | --- |
| Happ | TUN, client routing and connection selection | An individual client outage affects that device |
| Entry nodes | Client authentication, routing and domestic egress | A configured backup entry can serve new connections |
| Exit nodes | Egress for traffic sent from the entry | The entry selects another configured exit if one is reachable |
| Subscription host | HTTPS delivery of personal profiles | The client can use paths in its cached profile |
| Management computer | Configures nodes and publishes updates | Nodes can keep serving their active configuration while the computer is offline |

## Changing the node inventory

The full TOML configuration records stable IDs, roles, providers, addresses, desired states and permitted connections, including their transports. Create cloud servers with your provider, then run `vpnctl apply` to configure the servers over SSH. The CLI records each node's applied configuration separately from the desired inventory. Profile export requires active access on every entry in the user's scope.

Add or remove entries and exits independently. Keep the existing IDs and state files to retain credentials. Node IDs are independent of their order in the inventory. Keep the existing publication host, base URL and domestic routing policy when adding VPN nodes.

| Change | Operator action | User experience |
| --- | --- | --- |
| One entry to three | Prepare two entries, configure their connections, then apply and publish | Refresh and reconnect to receive the new paths at the same URL |
| Three entries to two | Drain the selected entry and retire it after the grace period | Refreshed profiles use two entries |
| One exit to two | Prepare the exit and add its service connections to the entries that will use it | Those entries gain an exit fallback |
| Two exits to one | Drain the exit so entries stop selecting it before retirement | Traffic requiring an exit uses the remaining path |

Before draining an entry, run `vpnctl access list`. Each published subscription must retain at least one active entry in its scope. If a subscription would lose its last entry, stop here. That credential would become pending and block publication for everyone. Issuing another link leaves the old subscription in the publication. Move subscription hosting before draining its host. Changing an existing publication's base URL requires a separate migration.

Set `desired_state = "draining"` on the node and run `vpnctl apply`. The updated configuration stops selecting it for new paths. Clients with cached profiles have 24 hours by default to refresh. To change the grace period, pass `--grace-seconds` with the number of seconds the first time you apply this change.

Once the grace period expires, set `desired_state = "absent"` and run `vpnctl apply` again. Publish the updated profiles first if you host subscriptions. Before retiring an exit, finish draining any entries that still depend on it. Retirement stops managed services on SSH nodes. Delete the VPS separately through its provider.

Keep the node in the TOML file until retirement finishes. Both `plan` and `apply` reject an omitted node with a confirmed release. If only some nodes confirmed the deployment, restore the original configuration and retry `vpnctl apply` with those nodes active. Draining requires a verified deployment snapshot.

If the omitted node has no confirmed release, `vpnctl plan` marks it as `inspect`. Check the host for running services. Activation can succeed before a later step fails.

## Connection failover

With multiple configured paths, generated Xray configurations use `burstObservatory` to probe each candidate and `leastPing` to select a working path. The balancer sets `fallbackTag` to a `blackhole` outbound so exhausting all candidates blocks the request. In `[failover]`, set `probe_url` to an HTTP(S) URL with an IP address and make sure each candidate can reach it under its routing policy. [Xray routing](https://xtls.github.io/en/config/routing.html) and [observatory](https://xtls.github.io/en/config/observatory.html)

The entry can select among its configured exits. A full Xray client profile can select among its permitted entries. Test client failover on the Happ builds you use. Native Happ subscriptions list available entries and leave connection selection to Happ.

Failover affects new connections. A call or download may stop while the application reconnects. With one entry and one exit, losing the entry stops the cascade. Losing the exit blocks connections that require it. The pilot proposed direct client paths to cover entry outages, where permitted and where the exit remained reachable.

Probe from the user's network to measure client reachability. Data-center probes can help identify a wider outage. Track exit IP changes and service logins to see whether small latency changes cause frequent switching. The [pilot plan](operations.md) lists failure cases to test.

## One subscription URL per user

Issue a separate subscription for each user. In a URL such as `https://vpn.example.net:8443/subscriptions/<credential>.json`, the path contains the same credential the VPN uses for authentication. Anyone with the URL can connect.

Include backup paths in the profile before an outage so clients can use them while the update endpoint is unavailable.

## Subscription format

| Publication format | What Happ receives |
| --- | --- |
| Native Happ | A Base64-encoded list of VLESS links and a Happ routing header. The entry handles destination routing. This is the default for the two-server setup with WebSocket ingress. |
| Full Xray JSON | One configuration with routing, DNS and, for multiple paths, balancing. The server sends the required Happ metadata as HTTP headers. Test the profile with the Xray core embedded in each Happ build. |

Happ passes the full JSON to its embedded Xray core, so that configuration includes its own split tunneling and DNS. For a list of links, verify automatic failover separately from manual server selection. [Happ subscription formats](https://www.happ.su/main/dev-docs/examples-of-links-and-parameters)

After deploying or changing paths, refresh the subscription in Happ and reconnect. Test download, activation and reconnection separately, including in the background, after sleep and across Wi-Fi and mobile networks.

## Subscription hosting

The default subscription host runs Nginx on the entry. The pilot proposed two endpoints serving the same profile revision on separate domains, providers and preferably DNS services. A single CDN or DNS zone can fail for both copies. Moving an owned domain between hosts can help when an IP becomes unreachable. Domain-level blocking needs a recovery mechanism that the client supports.

Happ lists `fallback-url` under advanced parameters requiring Provider ID. It documents fallback on HTTP 300–599 responses or a nine-second timeout. Including the fallback in the import URL makes it available on first import. Automatic updates use a whole-hour interval and can be deferred until the next launch. Test fallback and first import on each target build. [Happ subscription management](https://www.happ.su/main/dev-docs/app-management)

Provider ID requires registration and a daily request from Happ with a hardware identifier, a domain hash and OS details. Check account conditions and behavior during extended validation outages before relying on it. [Happ Provider ID](https://www.happ.su/main/dev-docs/provider-id)

| Pilot hosting option | What to check |
| --- | --- |
| Two small HTTPS services | Serve the same JSON and custom headers. Maintain both processes and certificates. |
| Object storage at separate providers | Candidate for subscription files and geodata mirrors. Check headers, MIME type, caching and disabled directory listings. |
| Google Docs page | Excluded from the pilot because the response needs to be machine-readable without login or a viewer. |
| One foreign CDN | Reachability from Russia can differ between CDN and origin. Plan for an independent recovery endpoint. |

For any alternate host, verify the response body and headers with Happ, including whether it accepts comment prefixes before JSON. [Yandex Object Storage](https://yandex.cloud/en/docs/storage/concepts/hosting) and [Selectel S3](https://docs.selectel.ru/en/s3/buckets/website/)

## Domestic traffic policy

The default two-server configuration sends traffic matching the Russian domain lists or IP ranges through the entry. Other public IPv4 traffic goes through the exit.

Strict allowlists require the full TOML format and full Xray JSON subscriptions. On a new network, omit `websocket_port` from `[publication]` to publish JSON by default.

If you already publish native Happ subscriptions, switch formats **before changing the policy**. Otherwise, `apply` can activate the new server rules and then fail to publish the profiles.

1. With the current configuration still active, run `vpnctl access list`. Choose an active index and substitute it for `1` in `vpnctl access publish --client-format json --access-index 1`. This republishes all existing subscriptions in JSON at their current URLs. Future runs of `apply` reuse this format.
2. Refresh the subscription and reconnect in each Happ build you use. Check the routes. The full profile uses RAW/TCP with REALITY and sends Russian traffic directly from the device.
3. If you started with the two-address file, use the [two-server template](../src/vpnctl/assets/two-hop.toml) to prepare the full TOML. Replace its placeholders with your current settings. For `{entry_dns}`, replace the dots in the entry IPv4 address with hyphens. Keep the project, node and connection IDs, SSH settings, server addresses and publication URL.

In `[policy]`, set `default_route = "block"` and put allowed foreign ranges in `foreign_ips`. Put names that the profile needs to resolve in `foreign_domains`. A foreign domain match can select a tunnel on the first hop. Its resolved address must also match the foreign IP rules on later hops. Include the destinations you use for route checks. Review `vpnctl plan`, run `vpnctl apply` and check the routes again.

| Client traffic | Full Xray client profile | Entry | Exit |
| --- | --- | --- | --- |
| Private, loopback and link-local addresses | Block | Block | Block |
| Russian domain or IP range | Direct | Domestic egress | Block |
| Other public IPv4 traffic with the default two-server policy | Send to an entry | Send to an exit if configured | Allow eligible IPs |
| Foreign IP allowed by strict policy | Send to an entry | Send to an exit if configured | Allow |
| Unmatched traffic under strict policy | Block | Block | Block |

Service connections and resolver requests have their own rules. A connection that requires an exit blocks if no exit is available. The pilot also proposed allowing specific LANs on the device while denying client access to those networks from either server.

The policy rejects conflicting Russian and foreign domain lists. A suffix such as `*.ru` alone cannot establish service ownership. GeoIP and SNI have incomplete coverage. Test applications that use shared CDNs, change addresses or use Encrypted Client Hello (ECH) separately.

The entry firewall sees the exit address on the outer tunnel connection. The generated Xray policy uses `AsIs` and resolves matched domains on the client or entry before routing the resulting IP through a second pass. This applies IP rules before forwarding, including the Russian ranges that take priority over a foreign domain match. At the exit, the policy checks the final IP again. A block at the exit still means the request reached the foreign data center. Xray's `IPIfNonMatch` strategy can skip a routing lookup on an earlier domain match, and a routing lookup alone leaves the original destination intact. [Xray domainStrategy](https://xtls.github.io/en/config/routing.html)

The generated configuration uses DNS over HTTPS with separate resolver groups for domestic and foreign names. On the client and entry, domestic lookups use local egress and foreign lookups use the foreign path. The two-server configuration blocks IPv6 and returns an empty successful AAAA response for permitted domains so clients can try IPv4. Include A, AAAA and CNAME cases when testing policy changes.

## Updating routing rules

With default geodata sources enabled, Russian domain lists come from `category-ru` and `ru-available-only-inside` in runetfreedom's geosite bundle. The default IP category is `ru` from the Loyalsoldier GeoIP release. The `ru-blocked` category describes restrictions and is unsuitable as a list of domestic destinations. [runetfreedom categories](https://github.com/runetfreedom/russia-v2ray-rules-dat) and [category-ru](https://github.com/v2fly/domain-list-community/blob/master/data/category-ru)

The CLI validates the selected categories before deployment. Test the routes before publishing and retain the previous bundle for rollback. Full Xray export embeds the selected domain and IP rules so Happ can load the profile without a matching local geodata file. If you use Happ's geofile updates separately, test when the device applies them. Happ documents a weekly update limit and a `LastUpdated` field. [Happ routing](https://www.happ.su/main/dev-docs/routing)

## Credentials and trust

- Issue one credential per user. `vpnctl` has no revocation command. If a link leaks, issuing a new credential or removing the published file leaves the old credential usable. Manual changes to listeners can also be undone by the next `apply`, which reads the saved credentials.
- Store administrative keys separately from subscriptions and the repository. Omit subscription URLs from access logs, analytics and diagnostic messages.
- Restrict public access to management interfaces such as Xray's management API or an administrative panel. Hidden or encrypted links still require client authentication and a way to revoke their credentials.

A host that stores a subscription or terminates its TLS connection can read the credentials, including a managed storage operator serving the profile over HTTPS. An entry that routes by destination sees destination metadata. HTTPS content remains encrypted between the application and the site. Self-hosting still requires trusting the client, virtualization and cloud providers, and DNS services.
