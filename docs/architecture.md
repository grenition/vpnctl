# VPN architecture and subscription delivery

The network has N Russian entry nodes and M foreign exit nodes. A cascade starts with one of each. Operators can resize each group independently while users keep their subscription URLs.

Pilot design, **17 November 2026**. The [research report](research.md) explains the protocol choices.

## Network topology

```mermaid
flowchart LR
    C[Happ]
    R["N Russian entries"]
    E["M foreign exits"]
    RU[Russian destinations]
    WEB[Foreign destinations]
    C -->|primary paths| R
    C -.->|if permitted and reachable| E
    C -->|split tunneling| RU
    R -->|available exits| E
    R -->|local egress| RU
    E --> WEB
```

Each entry receives a list of permitted exits. The arrows connect groups. “EU” denotes the foreign exit role throughout this design and can include locations outside Europe.

Choose different providers and autonomous systems (ASNs) for redundant nodes. Two brands belonging to one reseller can share a point of failure.

The entry terminates the client proxy connection and routes each destination separately. Forwarding an encrypted TCP stream alone gives the entry no opportunity to select routes by site.

The cascade changes the network path and source of the foreign connection. The design assumes ordinary VPS connectivity without a dedicated international L2 circuit or a filtering exemption.

Two independent TCP listeners on the same IP and port 443 require a connection dispatcher. A single entry can test REALITY and XHTTP in sequence. Separate entries can run different transports.

Simultaneous tests at one site require a second IP or a verified port-sharing configuration. Distributing two transports across two nodes gives each a different backup transport. Two independent instances of each require additional addresses or components.

## Components

| Component | Role | Failure behavior |
| --- | --- | --- |
| Happ | TUN, local routing rules and connection selection | Other users continue working |
| N Russian entries | Authentication, routing and domestic egress | The client selects another entry or a permitted direct foreign path if available |
| M foreign exits | Access to foreign services | The entry selects another exit or blocks foreign traffic if none respond |
| Two subscription endpoints | Serve the same revision of personal profiles | Clients use a previously supplied fallback |
| Controller | Generates configurations, provisions servers and publishes updates | Existing nodes and cached subscriptions keep working |

With one entry and one exit, each hop has a single node. A reachable, permitted direct exit can cover an entry failure. Losing the only exit stops foreign access.

Subscription hosting and infrastructure management scale independently of N and M. Existing nodes should survive a controller outage. Adding a VPN node should not require a new subscription host.

## Changing the node inventory

One inventory records each node's stable ID, role, provider, addresses, transports and desired state. The controller tracks actual readiness separately and publishes a node only after its checks pass.

The generator derives server configurations and personal subscriptions from this inventory. Adding or removing a neighbor preserves other nodes' IDs, user keys and subscription URLs. A node keeps its ID when its list position changes.

| Change | Controller action | User experience |
| --- | --- | --- |
| RU: 1 → 3 | Prepare two entries, configure credentials and routes, verify them and publish the paths | Refresh and apply the profile to receive more paths at the same URL |
| RU: 3 → 2 | Remove the selected entry from new subscriptions, retain it during the transition, then delete it | The refreshed profile contains two entries |
| EU: 1 → 2 | Add the verified exit to entries and update subscriptions if direct access is permitted | The current entry gains a fallback. A refresh adds any new direct path |
| EU: 2 → 1 | Remove the exit from every entry and direct client path before retiring it | The remaining exit works with the same subscription URL |

Changing node counts preserves domestic routing. An empty exit group blocks foreign access, including direct fallback from Russia.

Retire nodes in stages. New configurations stop selecting a draining node while cached profiles may still use it. The administrator sets a deadline. Clients that miss it may need to refresh before they regain access.

These are design requirements. The pilot leaves inventory tooling and deployment methods open and tests 1 → 3 → 2 transitions and retries. [Pilot plan](operations.md)

## Connection failover

The pilot uses one “Auto” profile. The generator builds its Xray outbounds from the current inventory. Multiple paths let the client select an entry and the entry select an exit.

Xray's HTTP observatory supplies measurements for `leastPing` and `leastLoad`. Set `fallbackTag` to a `blackhole` outbound so exhausting all paths cannot select the default outbound. [Xray routing](https://xtls.github.io/en/config/routing.html) and [observatory](https://xtls.github.io/en/config/observatory.html)

Path changes affect new connections. Applications must reconnect existing TCP sessions, so a call or download can stop during failover.

The client measures reachability from the user's network. Data-center probes help the operator identify a wider outage.

Allowlist the HTTPS probe destinations and route each probe through the specific outbound it tests. Otherwise it may measure a direct path or report that all tunnels failed because its own request was blocked.

Measure exit changes and service login behavior to avoid switching public IPs on small latency fluctuations. The [pilot](operations.md) covers strategy and threshold selection.

## One subscription URL per user

Each user receives a permanent URL such as `https://sub.example.com/s/<random-token>`. The generator updates its contents and maintains separate credentials for that user on the nodes.

Distribute primary and fallback paths ahead of time in case the update endpoint goes offline during a failure. Clients keep the last working configuration. Keep old nodes online through the transition.

Happ documents `fallback-url` for first import, HTTP 300–599 responses and a nine-second timeout. It lists this option under advanced parameters requiring Provider ID. Check the first-import behavior on every target build. [Happ app management](https://www.happ.su/main/dev-docs/app-management)

Provider ID requires registration and a daily request from Happ with a hardware identifier, a domain hash and OS details. Check account conditions and extended validation outages before depending on it. [Provider ID](https://www.happ.su/main/dev-docs/provider-id)

Moving an owned domain between hosts can cover some IP outages if Provider ID is unsuitable. A block on the domain itself requires a different recovery mechanism that the client supports.

## Subscription format

| Format | Capability | What to test |
| --- | --- | --- |
| URI list and routing profile | Distributes several servers in one subscription | Verify automatic failover separately from manual server selection |
| Full Xray JSON | Combines routing, DNS and balancing in one profile | Check every field against each Happ build's embedded core |

The proposal uses full JSON for centrally managed server selection. Happ passes JSON directly to Xray, so the generator must include split tunneling and DNS in the configuration. [Happ formats](https://www.happ.su/main/dev-docs/examples-of-links-and-parameters)

A download can finish before the running tunnel applies the profile. Test download, activation and reconnection separately, including background use, sleep and Wi-Fi/mobile transitions.

Happ specifies its automatic update interval in whole hours. The OS may defer updates until the next launch. Clients need fallback paths in the cached profile. [Update parameters](https://www.happ.su/main/dev-docs/app-management)

## Subscription hosting

| Option | Use | Constraint |
| --- | --- | --- |
| Two small HTTPS services | Preferred for full JSON and custom headers | Maintain certificates and processes |
| Object storage at different providers | Candidate for static files and geodata mirrors | Check custom headers, MIME type, caching and disabled listings |
| Google Docs page | Excluded from the baseline | Clients need a predictable machine-readable response without login or a viewer page |
| One foreign CDN | Insufficient as the only recovery endpoint | CDN and origin reachability from Russia can differ |

[Yandex Object Storage](https://yandex.cloud/en/docs/storage/concepts/hosting) and [Selectel S3](https://docs.selectel.ru/en/s3/buckets/website/) support static hosting. Test Happ's full subscription contract, including whether it accepts comment prefixes before JSON.

An operator that terminates TLS or stores the subscription can read client keys. Using managed storage requires trusting that operator even with HTTPS delivery.

Host the fallback on another domain at a separate provider. Use independent DNS providers where possible. Subdomains in the same zone or two copies behind one CDN can fail together.

## Domestic traffic policy

A Russian destination means a domain in a maintained service list or a final IP in the selected Russian network ranges. Company ownership, DNS suffix and physical IP location can differ.

The proposed strict policy permits foreign egress for approved destinations only. Unknown destinations use domestic egress or are blocked. This reduces unintended foreign routing and requires maintaining the foreign allowlist.

| Priority | Destination | Happ | Russian entry | Foreign exit |
| --- | --- | --- | --- | --- |
| 1 | Tunnel and management connections | Narrow service exceptions | Exact exceptions for exits | Replies to established service connections |
| 2 | Local networks and cloud metadata | Direct only for explicitly allowed LANs | Deny client access | Deny client access |
| 3 | Russian domain or final IP | Direct | Domestic egress | Deny |
| 4 | Explicitly allowed foreign destination | Use selected tunnel | Forward through an available exit | Allow after checking the final address |
| 5 | Other destinations | Direct or block according to profile | Domestic egress or block | Deny |

Russian IP ranges take precedence over foreign permissions. Stop publication on conflicting domain lists until someone resolves the exception. A suffix such as `*.ru` alone cannot establish service ownership.

Classify traffic before sending it from the entry to the exit. The exit checks the result again. An exit-side block still means the request reached the foreign data center.

The entry firewall sees the tunnel's outer destination. Proxy rules must check domains and resolved IPs before encapsulation. The exit firewall checks the actual outbound addresses.

Route domestic DNS domestically and permitted foreign DNS through the foreign path. Account for A, AAAA, CNAME and IPv6. Block unsupported IPv6 inside the tunnel to prevent unintended routing.

Xray routing lookups preserve the original request destination. If the exit resolves the domain again, it can choose a different IP. Strict routing needs the entry to pass the validated final IP or to block the request until that behavior is verified. [Xray domainStrategy](https://xtls.github.io/en/config/routing.html)

An earlier domain match can bypass DNS checks with `IPIfNonMatch`. The pilot verifies rule order and address resolution before allowing foreign egress. Loading GeoIP alone does not enforce this priority.

The policy enforces the selected lists and permissions. GeoIP and SNI cannot classify every service. Test ECH, shared CDNs and address changes separately.

## Updating routing rules

[runetfreedom](https://github.com/runetfreedom/russia-v2ray-rules-dat) supplies categories for blocked resources and domains available only from Russia. [category-ru](https://github.com/v2fly/domain-list-community/blob/master/data/category-ru) includes company lists beyond the national DNS suffix. The `ru-blocked` list describes restrictions and is unsuitable as a domestic destination list.

Validate required categories, build the configuration and test routes before publishing. Deliver matching assets to clients and servers and retain the previous bundle for rollback.

Happ describes a weekly geofile update limit and a `LastUpdated` field. Test their interaction on devices to establish when a phone actually applies an upstream update. [Happ routing](https://www.happ.su/main/dev-docs/routing)

## Credentials and trust

- Issue a separate subscription token and access keys per user. Revoke both after a leak.
- Store administrative keys separately from subscriptions and the repository.
- Omit subscription URLs containing tokens from access logs, analytics and diagnostic messages.
- Restrict public access to Xray's management API and any administrative panel.
- Authenticate clients and support key revocation even when using hidden or encrypted links.

An entry that routes by destination sees destination metadata. HTTPS content remains encrypted between the application and the site. Self-hosting still requires trusting the client, virtualization operator, DNS services and cloud providers.
