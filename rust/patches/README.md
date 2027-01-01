# Android integration patches

`../upstream.json` pins the source revision. Run `python scripts/prepare_rust.py`
from the repository root before invoking Cargo directly. The AAR build does this
automatically. `--source PATH` accepts an existing upstream Git checkout for
offline preparation. Generated sources live in `rust/.upstream/`, outside Cargo's
shared dependency cache. Do not edit them as project source.

Patch filenames use four-digit prefixes and are applied in filename order.
Keep this ordering when adding or renumbering patches.

- `0001-android-lwip-errno.patch` selects LwIP's direct system errno include on
  Android, preventing an existing `errno` macro from expanding inside the
  indirect header name with newer NDK headers.
- `0002-android-system-dns.patch` shares Android nameservers with bootstrap
  and ECH lookups. It uses the upstream network generation to invalidate
  cached answers and reject stale in-flight `system` replies.
- `0003-android-tproxy.patch` enables upstream transparent TCP and dual-stack
  UDP on Android and maps `tproxy-port` to an externally managed listener. It adds ROOT
  UID/package lookup and externally managed named-listener firewall defaults.
- `0004-http-process-lookup.patch` lets the Android embedder attribute plain HTTP
  and CONNECT connections using the accepted socket's original endpoints. The
  existing lookup policy and authoritative unknown results also apply here.
- `0005-proxy-ip-read-only.patch` lets exit-IP probes use the existing group
  selection logic without changing group usage, selection, fallback rotation,
  or health state.
- `0006-dns-events.patch` observes completed DNS responses, preserves the
  selected reply source and carries flow UIDs into the DNS outbound. It
  reuses parsed address questions and queues formatting and bounded UID
  lookups separately from replies. Subscribers receive the latest 1,000
  events from the current session before live events.
- `0007-dns-tcp-frame-write.patch` sends the TCP DNS length prefix and
  payload together to avoid waiting on a delayed ACK between them.
- `0008-socks5-udp-association.patch` exposes the native SOCKS5 UDP session
  table to authenticated bridge listeners. Both inputs use the same destination
  keys, routing, connection tracking, reply source and idle eviction. The bridge
  supplies the TUN inbound type before DNS mapping. Native SOCKS5 clients
  keep their own inbound type and can still resolve FakeIP addresses.
  The bridge writes the PROXY v2 reply header directly into the space
  reserved by the upstream relay.
- `0009-mihomo-delay-probes.patch` uses HEAD for both delay modes and applies
  Mihomo's default status policy to group, provider and API probes.
- `0010-lazy-ech-dns.patch` resolves ECH on the first TLS dial and shares
  successful results across dials. Static nodes honor the configured
  `proxy-server-nameserver` DoH pool. Shadowsocks plugins still resolve ECH
  when the profile loads.
- `0011-lwip-tun-mtu.patch` exposes the existing lwIP constructor so the VPN
  can set its MTU while retaining the Android queue capacities.
- `0012-rule-provider-generation.patch` invalidates cached process lookup
  demand when a provider installs a new rule set, including nested rules.
- `0013-background-timers.patch` lets the standalone Android CLI defer
  periodic health checks and provider refreshes on a shared watch channel.
- `0014-provider-import.patch` exposes provider cache state for imports and
  revalidates stale caches only when a refresh interval is configured.
- `0015-subscription-http.patch` applies Android subscription redirect and
  request header policies and checks HWID denial headers before reading the body.
- `0016-android-geodata.patch` prefers the Android-managed `ASN.mmdb` and
  `GeoSite.dat` in Meow's home for discovery and downloads. Explicit profile
  paths keep Meow's normal directory checks.

Preparation checks every patch against the pinned sources before applying it.
When updating the pin, review and regenerate these patches, then run the Android
network tests to verify TPROXY behavior.
