# VPN research sources

Reviewed **17 November 2026**. GitHub dates use `created_at` or `published_at` to distinguish publication from later page updates.

## Interpreting the evidence

| Source type | Establishes | Limits |
| --- | --- | --- |
| Documentation and releases | Documented version capabilities and constraints | Reachability depends on the carrier |
| Participant report | Symptoms on the stated network and configuration | Cause and nationwide prevalence require separate evidence |
| Pricing page | Listed price and specifications | Final bill, availability and VPN suitability require verification |
| Design decision | Proposed system behavior | Implementation and performance require testing |

## Dated discussions and releases

| Source | Date | Relevance |
| --- | --- | --- |
| [net4people 671: widespread IP blocking](https://github.com/net4people/bbs/issues/671) | Thread opened 30 September 2026 | First-hand reports. Address lists age quickly |
| [Measurements from Tatarstan](https://github.com/net4people/bbs/issues/671#issuecomment-6893004368) | Comment on 15 November 2026 covering September–November | Comparison of several hosts from one connection |
| [Restored access](https://github.com/net4people/bbs/issues/671#issuecomment-6720612072) | 8 November 2026 | A participant reported recovery. The proposed explanation about AI filters remains speculative |
| [Xray 7405: fingerprint selection](https://github.com/XTLS/Xray-core/issues/7405) | 14 November 2026 | Feature request and operator observations. Check implementation status separately |
| [Xray 7259: REALITY compatibility](https://github.com/XTLS/Xray-core/issues/7259) | Thread opened 26 October 2026 | Handshake failure following a version change. A failure alone cannot establish DPI |
| [Developer response on the fingerprint](https://github.com/XTLS/Xray-core/issues/7259#issuecomment-6733195752) | 9 November 2026 | Links the fingerprint change to a release. The statement about blocking concerns the time of the comment |
| [Xray 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) | 9 November 2026 | Server and core release reviewed |
| [XDRIVE and Google Drive](https://github.com/XTLS/Xray-core/pull/7352) | 9 November 2026 | Public testing with version and cloud backend dependencies |
| [Happ Desktop 4.8.1](https://github.com/Happ-proxy/happ-desktop/releases/tag/4.8.1) | 6 November 2026 | Xray 26.10.31 and DNS/IPv6 fixes for Linux TUN |
| [net4people 650: mobile allowlists](https://github.com/net4people/bbs/issues/650) | Thread opened 19 August 2026, with activity through 5 November | The author limits observations to MTS and could not confirm behavior with the allowlist active |
| [runetfreedom geodata build](https://github.com/runetfreedom/russia-v2ray-rules-dat/commit/c8a107b19876b74e0ce79b3dd30d1dc6e283e8bb) | 17 November 2026, 12:20 UTC | Establishes the age of the reviewed build. Classification coverage needs separate validation |

## Protocol and client documentation

These pages were read on 17 November. Entries without a publication date retain that uncertainty.

| Source | Relevant information |
| --- | --- |
| [XHTTP discussion 4113](https://github.com/XTLS/Xray-core/discussions/4113) | Transport modes. Comparative performance on Russian networks still requires tests |
| [Xray gRPC recommendation](https://xtls.github.io/en/config/transports/grpc.html) | Migration to XHTTP |
| [REALITY](https://xtls.github.io/en/config/transports/reality.html) | Transport settings and compatibility |
| [Xray routing](https://xtls.github.io/en/config/routing.html) | Rules, balancing, fallback and the distinction between a lookup and a change of destination |
| [Observatory](https://xtls.github.io/en/config/observatory.html) | HTTP probes for outbounds |
| [Hysteria2 settings](https://v2.hysteria.network/docs/advanced/Full-Client-Config/) | QUIC restrictions, UDP blocking, Salamander and experimental Gecko |
| [AmneziaWG 3.1](https://amnezia.org/ru/blog/amneziawg-3-1-is-here%20) | Self-hosted option. The developer supplied the resilience claims |
| [Happ subscription management](https://www.happ.su/main/dev-docs/app-management) | Refresh interval, fallback URL and advanced parameters |
| [Provider ID](https://www.happ.su/main/dev-docs/provider-id) | Registration and daily request containing device data |
| [Happ privacy policy](https://www.happ.su/main/privacy-policy) | Vendor statements on diagnostics and HWID transmission. Independent audit remains outside this review |
| [Happ formats and JSON](https://www.happ.su/main/dev-docs/examples-of-links-and-parameters) | Passing complete JSON to the core and interaction with UI settings |
| [Happ routing](https://www.happ.su/main/dev-docs/routing) | Geofiles, profile binding and application after reconnect |
| [Hysteria2 in Happ](https://www.happ.su/main/faq/hysteria2) | URI and documented client parameters |
| [Crypto link](https://www.happ.su/main/dev-docs/crypto-link) | Conceals the subscription address. Hosting providers can still access hosted data |
| [runetfreedom](https://github.com/runetfreedom/russia-v2ray-rules-dat) | Category sources and stated update frequency |
| [category-ru](https://github.com/v2fly/domain-list-community/blob/master/data/category-ru) | Contents of the Russian domain category |
| [Remnawave](https://docs.rw/overview/comparison-of-functions/) and [Hosts](https://docs.rw/learn-en/hosts/) | Configuration management and how subscriptions represent nodes |

## Hosting and subscriptions

| Source | Findings as of 17 November |
| --- | --- |
| [Serverum](https://serverum.ru/) | Listed RUB 282/month with IPv4. API and suitability remained untested |
| [Timeweb Cloud](https://timeweb.cloud/services/vds-vps) | Listed MSK Ultra 15 at RUB 1,920/month. Other configurations may cost less |
| [Timeweb cloud-init](https://timeweb.cloud/docs/cloud-servers/manage-servers/cloud-init) | Documented initial server setup |
| [Hetzner Cloud](https://www.hetzner.com/cloud/) | Public product page. The current price of the selected VPS could not be confirmed |
| [Porkbun pricing](https://porkbun.com/products/domains/com) and [API](https://porkbun.com/api/json/v3/documentation) | .com from USD 11.81 and DNS management. No domain purchase took place |
| [Yandex Object Storage](https://yandex.cloud/en/docs/storage/concepts/hosting) | Static hosting and custom domains. Test Happ's header requirements |
| [Selectel S3](https://docs.selectel.ru/en/s3/buckets/website/) | Static hosting. Reachability from mobile networks requires testing |
| [Cloudflare on access from Russia](https://blog.cloudflare.com/russian-internet-users-are-unable-to-access-the-open-internet) | Connectivity report dated 26 June 2025. Historical basis for an independent fallback |

## Social posts and sources without verified dates

A [Reddit thread about Rostelecom mobile](https://www.reddit.com/r/methodvpn/comments/1xrjaqt/) describes differences between LTE and Wi-Fi. Replies disagree, and the available page shows relative timestamps only. The chronology therefore omits an exact date.

In a [Reddit thread on recurring REALITY failures](https://www.reddit.com/r/methodvpn/comments/1xli9de/), the author later qualified the initial conclusions. Check subsequent comments before attributing an outage to the mechanism in the title.

A [16 May 2026 post about XHTTP and CDNs](https://x.com/NFTCPS/status/2055492294833512750?lang=en) advertises a deployment method. It gives no November reachability measurements for Russian networks and did not inform the primary transport choice.

The Threads search produced no verifiable technical material for this decision. Its coverage was limited.

## Review limitations

- The review included no first-hand measurements from Russian carriers.
- Provider registration, payment and account-specific terms remained untested.
- Device tests for automatic failover, Provider ID and geofile activation remained outstanding.
- The GitHub MCP connection lacked Discussions support. The review used the web interface for the XHTTP discussion.
- The earlier Hetzner price link returned 404, so the estimate omitted that price.

For the next review, check Happ and Xray releases, subscription terms and pilot results first. Recheck forum reports about individual IPs before recommending any provider.
