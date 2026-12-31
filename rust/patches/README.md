# Android integration patches

`../upstream.json` pins the source revision. Run `python scripts/prepare_rust.py`
from the repository root before invoking Cargo directly. The AAR build does this
automatically. `--source PATH` accepts an existing upstream Git checkout for
offline preparation. Generated sources live in `rust/.upstream/`, outside Cargo's
shared dependency cache; do not edit them as project source.

Patch filenames use four-digit prefixes and are applied in filename order.
Keep this ordering when adding or renumbering patches.

- `0001-android-lwip-errno.patch`: selects LwIP's direct system errno include on
  Android, preventing an existing `errno` macro from expanding inside the
  indirect header name with newer NDK headers.
- `0002-android-system-dns.patch`: uses the upstream `system` transport and
  nameserver update API, shares physical-network snapshots with bootstrap/ECH
  DNS, invalidates cached answers, and rejects stale in-flight `system` replies.
- `0003-android-tproxy.patch`: enables upstream transparent TCP and dual-stack
  UDP on Android and maps `tproxy-port` to an externally managed listener. It adds ROOT
  UID/package lookup and externally managed named-listener firewall defaults.
- `0004-global-proxy-order.patch`: preserves Mihomo's GLOBAL member order (DIRECT,
  REJECT, declared proxies, declared groups) independently of dependency build
  order. The primary outbound remains the default without moving it in the list;
  saved selections take precedence and removed selections fall back to the primary.
- `0005-http-process-lookup.patch`: lets the Android embedder attribute plain HTTP
  and CONNECT connections using the accepted socket's original endpoints. The
  existing lookup policy and authoritative unknown results also apply here.
- `0006-proxy-ip-read-only.patch` lets exit-IP probes use the existing group
  selection logic without updating group usage, selection, or health state.
- `0007-dns-events.patch` observes completed DNS responses, preserves the
  selected reply source and carries flow UIDs into the DNS outbound. It
  reuses parsed address questions and queues formatting and bounded UID
  lookups separately from replies. Subscribers receive the latest 1,000
  events from the current session before live events.
- `0008-dns-tcp-frame-write.patch` sends the TCP DNS length prefix and
  payload together to avoid waiting on a delayed ACK between them.
- `0009-socks5-udp-association.patch` exposes the native SOCKS5 UDP session
  table to authenticated bridge listeners. Both inputs use the same destination
  keys, routing, connection tracking, reply source and idle eviction. The bridge
  supplies the TUN inbound type before DNS mapping. Native SOCKS5 clients
  keep their own inbound type and can still resolve FakeIP addresses.
  The bridge writes the PROXY v2 reply header directly into the space
  reserved by the upstream relay.
- `0010-mihomo-delay-probes.patch` uses HEAD for both delay modes and applies
  Mihomo's default status policy to group, provider and API probes.
- `0011-lazy-ech-dns.patch` defers top-level ECH lookups to the first TLS
  connection and shares validated results across dials. Shadowsocks plugins
  use upstream pre-resolution.
- `0012-lwip-tun-mtu.patch` exposes the existing lwIP constructor so the VPN
  can set its MTU while retaining the Android queue capacities.
- `0013-rule-provider-generation.patch` invalidates cached process lookup
  demand when a provider installs a new rule set, including nested rules.
- `0014-background-timers.patch` lets the standalone Android CLI defer
  periodic health checks and provider refreshes on a shared watch channel.
- `0016-subscription-http.patch` applies Android subscription redirect and
  request header policies and checks HWID denial headers before reading the body.
- `0017-android-geodata.patch` prefers the Android-managed `ASN.mmdb` and
  `GeoSite.dat` in Meow's home for discovery and downloads. Explicit profile
  paths keep Meow's normal directory checks.

Preparation checks every patch against the pinned sources before applying it.
When updating the pin, review and regenerate these patches, then run the Android
network tests; a clean compilation alone does not verify TPROXY behavior.
