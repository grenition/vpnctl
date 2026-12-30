# VPN operations and pilot tests

`vpnctl` configures existing SSH servers, manages local Lima VMs and publishes to one subscription host. See the [setup guide](../README.md) for installation and the [architecture](architecture.md) for routing and failover.

## Checking and rolling back a deployment

Before an update, back up the network configuration and state. Run `vpnctl check --json` and record the `config_revision` of the working deployment. Check that all active nodes report the same revision and that the route probes pass.

Before rolling back, check the `administration` section of `deployments/<config_revision>.json` in your private state directory. Each node's saved `cidrs` must allow the address it sees for SSH. For the default exit, that is the entry's address. Rollback restores the saved firewall rules, so you can lose SSH access even if the initial connection succeeds. Keep the provider's recovery console available.

To restore a verified deployment, run `vpnctl rollback <config_revision>` from the network directory. The CLI needs the saved releases, every node in the snapshot and, if you publish subscriptions, the matching publication. If the SSH preflight fails, no nodes change. Once activation starts, a restart can interrupt connections. Check the result for each node and for the subscription host.

Rollback affects only the nodes in the snapshot. The CLI marks newer credentials as pending locally. Nodes added after the snapshot keep their current configuration and may still accept those credentials.

Rollback leaves `network.toml` unchanged. If the configuration, CLI version or issued credentials differ from the snapshot, `vpnctl check` may report a revision mismatch. Review `vpnctl plan` before applying again. Rollback also pauses automatic geodata updates on restored nodes. Run `vpnctl geodata resume` for all active nodes or repeat `--node` to select individual nodes.

To restore only the published files, use `vpnctl access publish --release <release_id>` after restoring the matching entry releases. Use the `release_id` from the saved output of an earlier `vpnctl access publish --json` run. An empty ID stops the command. Omitting `--release` publishes the selected profile.

## Pilot scope

The [17 November 2026 study](research.md) proposed testing domestic routing and a personal Happ subscription with two nodes, then adding nodes to test failover and resizing. The provider figures and targets below date from that plan. Cloud provisioning and deletion, mirrored subscriptions and unattended replacement remain proposals.

## Choosing providers

| Candidate | Evidence at the time of review | Check before purchase |
| --- | --- | --- |
| Serverum, Moscow | Listed one CPU, 1 GB RAM, 20 GB NVMe and IPv4 for RUB 282/month including VAT | Provisioning and deletion APIs, cloud-init, proxy and traffic limits, reachability from client networks |
| Timeweb Cloud | Documented cloud-init and listed MSK Ultra 15 for RUB 1,920/month | Suitable plan, IPv4 price, ASN, traffic and proxy terms |
| Hetzner, foreign exit | Published cloud and API documentation. One November report described direct connectivity problems from Russia | Current pricing and availability, reachability from the selected Russian entries, registration and payment |
| Vultr or Linode, possible foreign exit | A net4people participant reached both from one connection on 15 November | Price including traffic, API, registration and target service availability from the assigned IP |

Sources include [Serverum](https://serverum.ru/), [Timeweb pricing](https://timeweb.cloud/services/vds-vps), [Timeweb cloud-init](https://timeweb.cloud/docs/cloud-servers/manage-servers/cloud-init), [Hetzner](https://www.hetzner.com/cloud/) and the [field report](https://github.com/net4people/bbs/issues/671#issuecomment-6893004368).

The Timeweb figure applies to the plan shown. The former source for a EUR 5.49 Hetzner price returned HTTP 404, so the estimate excludes that figure.

Before selecting a site, test the provider's operational controls.

1. Provision a VPS, supply its initial configuration and delete it through the API.
2. Check that backup nodes use independent ASNs and network operators.
3. Verify address replacement and whether switching subnet or provider is possible.
4. Check the included traffic, overage fees and sustained-load limits.
5. Review proxy terms and the owner's registration and payment options.
6. Verify recovery console access when both SSH and VPN are unavailable.

Choose hourly or monthly billing so you can switch providers during the pilot without losing a long prepayment.

## Domain and DNS

Porkbun listed .com domains from USD 11.81 and offered DNS and nameserver management through its API. Verify signup eligibility, payment, initial registration and renewal prices for the requested name. [Pricing](https://porkbun.com/products/domains/com) and [API](https://porkbun.com/api/json/v3/documentation)

Registrar choice alone cannot guarantee HTTPS reachability. Both primary and fallback domains should allow DNS and hosting moves independently of the VPN nodes.

Start the pilot with a 300-second TTL for owned DNS records. Caches, domain blocking and existing connections can extend recovery beyond five minutes.

## Budget

The pilot budget was still open in November. The estimates use N Russian entries (RU) and M foreign exits (EU), including exits outside Europe.

| Item | Assumption | Monthly cost |
| --- | --- | ---: |
| Russian entries | RUB 500 per node including addresses | RUB 500 × N |
| Foreign exits | RUB 800 per node including addresses and a sufficient traffic quota | RUB 800 × M |
| Two domains | Annual allowance spread over 12 months | RUB 200 |
| Subscriptions and operations | Static hosting or HTTP services on existing nodes, plus backups | RUB 200 |
| Rotation | Temporary overlap between old and new nodes | RUB 400 |
| **Total** | Vary N and M independently | **RUB (500 × N + 800 × M + 800)** |

| Inventory | Monthly estimate | Example use |
| --- | ---: | --- |
| 1 RU + 1 EU | RUB 2,100 | Two-node starting configuration |
| 3 RU + 1 EU | RUB 3,100 | Add Russian entries while retaining one exit |
| 2 RU + 1 EU | RUB 2,600 | Reduce the entry count from three to two |
| 2 RU + 2 EU | RUB 3,400 | Provide redundancy for both hops |

Price a paid CDN, bandwidth overages, payment fees, a separate panel host and any paid Happ features separately. Recalculate the estimate if the provider quotes exceed these allowances.

## Server sizing and traffic

Start measurements with 1–2 vCPUs and 1–2 GB RAM per node without a panel. Use the load test to determine actual requirements.

At 100 GB per user, ten users transfer 1 TB per month. Traffic through the cascade crosses both sites, so check how each provider bills it.

Ten concurrent users at 5 Mbit/s each need 50 Mbit/s before overhead. Size the surviving nodes to carry the load after a failure. Adding entries cannot increase the capacity of a single exit.

## Adding and retiring nodes

The pilot will test whether an operator can change the inventory and apply it through one workflow.

1. Prepare the new node and credentials, verify routes, then add the node to dependent configurations and subscriptions.
2. Remove a retiring node from new profiles, verify that dependent entries applied the change and give clients time to refresh.
3. Retain the old node until clients transition or the configured deadline expires. Then revoke its service keys and remove the resource.
4. On failure, resume from observed state or restore the previous configuration. Retries must reuse existing resources.

Retiring an entry requires clients to update. Retiring an exit also requires every dependent entry to update. An entry returning from an outage must apply current state before serving clients again.

Clients can refresh at the same URL while the subscription host stays reachable. A cached profile may keep using a draining node. Show the shutdown deadline and remaining connections so operators can account for devices that have been offline.

After changing entries, refresh the subscription in Happ and reconnect. In a macOS lab run with Happ 6.4.0 (build 2611051059), its Xray 26.10.31 core loaded a two-entry profile at startup. After the lab stopped both the primary entry and the subscription host, a new request used the cached fallback entry.

## Automated node replacement

The proposed controller would store node inventory, component versions, secret references and the active configuration revision. An administrator could deploy from their workstation. Unattended recovery would require a runner that can reach the provider API and the management endpoints.

1. Classify the fault as a process, configuration, IP, subnet or carrier-path problem.
2. Choose a replacement based on provider and ASN as well as address availability.
3. Provision through the provider API with cloud-init or a prepared image.
4. Install the pinned versions, keys, certificates and routing policy.
5. Validate the configuration and send an HTTPS request through the new node.
6. Verify domestic routes and check for unintended direct egress.
7. Update both subscription endpoints and all dependent node configurations.
8. Keep the old node during client migration. Remove it after verification or at the configured deadline.

Ansible can use SSH without interactive login. Run it from a network that can reach the management endpoint or use the provider's management facilities.

Track resources across retries to avoid duplicate VPS instances. Cap concurrent provisioning, limit spending and stop after repeated failures.

## Pilot rollout and revocation tests

Record the server Xray version, Happ builds, configuration revision and geodata for each rollout. Test the update on one node and one device before wider deployment.

When testing mirrored subscriptions, publish a complete bundle to the backup endpoint before the primary. Keep the working and previous bundles available while uploading new files.

The pilot calls for a [revocation workflow](architecture.md#credentials-and-trust) that the CLI does not yet support. Test removal of the user's credentials from all entries, any direct exits and all subscription mirrors. Check whether active sessions terminate and whether the next deployment keeps the old credentials disabled.

## Metrics

| Metric | Purpose |
| --- | --- |
| Successful HTTPS requests per path | Select primary and fallback connections |
| Time to first response and p95 latency | Compare paths and detect degradation |
| Throughput, loss, CPU and RAM | Size the VPS |
| Exit and public IP changes | Detect excessive switching |
| Configuration and geodata age | Detect stalled updates |
| Node replacement time and actual cost | Check recovery and budget assumptions |

Use a small HTTPS response for continuous monitoring. Reserve 1 MiB and 16 MiB downloads for diagnosis and limited scheduled tests to conserve quota.

Verify the expected HTTP status, size and content. A 403, application error or destination-side restriction alone cannot establish a tunnel failure.

## Pilot matrix

Allow 72 hours for initial testing and 7–14 days of observation after fixes. Adjust coverage according to the inventory, available testers and results.

| Dimension | Coverage |
| --- | --- |
| Mobile carriers | MTS, MegaFon, Beeline and T2 as testers become available |
| Home networks | At least two independent providers |
| Geography | Moscow and at least one additional location if a tester is available |
| Clients | Every OS that users will run |
| macOS | Test DMG and App Store builds separately if both are in use |
| Transports | VLESS with RAW/TCP and REALITY, and VLESS with XHTTP and TLS. Record a separate result for Hysteria2 if tested |
| Network state | Wi-Fi, LTE/5G, switching networks, background operation and wake |
| Allowlist mode | Record actual observations and identify missing tests |

A single carrier in one region covers only part of its network. Record time, region, network, client version and configuration ID with each result.

## Failure tests

The following are proposed tests and expected results.

| Test | Expected result |
| --- | --- |
| Stop entry A after the client loads a profile with an alternative entry | Client selects the alternative without reimporting |
| Stop exit A while exit B is available | Entry selects B and new requests recover |
| Stop the only Russian entry | The cascade stops. Foreign access requires a reachable, preauthorized direct exit |
| Stop the only foreign exit | Foreign access stops and domestic destinations retain the intended local route |
| Resize entries 1 → 3 → 2 with one exit | The same reachable URL delivers the new inventory and remaining nodes keep their keys and IDs |
| Resize exits 1 → 2 → 1 | Entries apply the new inventory and active configurations drop the retired exit |
| Apply the same inventory again | VPS count and keys remain stable |
| Interrupt provisioning before publication | Working paths remain available and retry resumes without duplicates |
| Bring back a client with a stale subscription after retiring its entry | Refresh works at the same URL. Until then, access depends on the cached paths |
| Disable every foreign path | Permitted foreign traffic fails closed |
| Make the primary subscription host unavailable before the first import | On builds with the configured fallback mechanism, the first import retrieves the subscription from the backup |
| Return HTTP 500 or time out at the primary during refresh | If fallback is configured, Happ retrieves the working profile from the backup |
| Return HTTP 200 with damaged JSON | Client retains the working profile. Measure whether it tries the backup |
| Block Provider ID validation | Record which features continue working and for how long |
| Stop both subscription endpoints | Clients with cached profiles can still connect to the nodes they can reach |
| Update JSON while the tunnel runs | Record activation time and whether reconnection is necessary |
| Publish corrupt geofiles | Clients and servers keep the last complete bundle |
| Deliberately send a Russian domain through the client proxy | Entry uses domestic egress. Counters and the controlled test show no forwarding to the foreign tunnel |
| Test domestic IPv4 and IPv6 literals and a domain with a CNAME | Allowed domestic traffic uses domestic egress. IPv6 is blocked if the configuration disables it |
| Return different DNS answers in Russia and abroad, including a Russian IP | Entry passes the verified IP or blocks the request. A later lookup cannot change the destination |
| Revoke one user | All of that user's entry paths close and other users retain access |
| Rebuild a node from scratch | Automation restores service without manual server changes |

Pilot targets are 60 seconds for new requests to recover using a known healthy backup and 15 minutes to create a replacement. Verify these targets before agreeing to an SLA. A single node in a role has no same-role failover.

## Readiness for operation

- Test every Happ build in use and automatic path selection wherever backups exist.
- Test first import and refresh after loss of the primary subscription endpoint.
- Verify acceptable Provider ID behavior or revisit subscription delivery.
- Verify routing, including DNS, IPv6 and loss of all exits.
- Provision, replace nodes and revoke access through one workflow.
- Add and retire nodes, keep the subscription URL stable and confirm retries avoid duplicates.
- Compare the actual bill and traffic quota with the budget.

If the pilot needs a panel for node, user or subscription template management, consider Remnawave. Test VPS provisioning, client failover and routing separately. [Remnawave features](https://docs.rw/overview/comparison-of-functions/) and [Hosts model](https://docs.rw/learn-en/hosts/)
