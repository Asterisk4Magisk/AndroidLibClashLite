# Mihomo / Go

[Project overview](../README.md) · [Meow / Rust](../rust/README.md)

Mihomo is pinned in [go.mod](go.mod). This directory contains the `libclash*.go`
API, Android runtime environment, native adapters and Mihomo source overlays.
The Go module path is `cfa`; the public Java package is `libclash`.
Java builds combine `android/libclash` and `go/libclash` with generated gomobile
bindings. Source preparation is handled by `scripts/prepare_go.py`.

Unless a command explicitly changes directory, run it from the repository root.

## Build

Requirements: Go (version from `go/go.mod`), JDK 21+, Python 3.10+, Android SDK
platform 37.0, Build Tools 37.0.0 and NDK 28.2.13676358. Set `ANDROID_HOME`,
`ANDROID_NDK_HOME` and `JAVA_HOME`. No Gradle or separate Kotlin compiler is required.

```sh
python scripts/build_go.py
```

Outputs: `libclash.aar` and `libclash-sources.jar`. The default build includes
armeabi-v7a, arm64-v8a, x86 and x86_64 at API 26 with 16 KB ELF alignment. Use
`--arch amd64` for one ABI, `--output <file.aar>` to select an output, or
`--work-dir <directory>` to retain generated sources and logs.
Set `SOURCE_DATE_EPOCH` for a fixed build timestamp.
Builds do not require an application checkout or modify the Go module cache.

Each ABI contains only:

| File | Role |
| --- | --- |
| `libgojni.so` | Mihomo Core, gomobile JNI bindings and CLI entry point |
| `libmihomo.so` | Small executable that loads the sibling `libgojni.so` |

## Android API

```kotlin
implementation(files("libs/libclash.aar"))
```

The entry point is `libclash.Libclash`. Call
`libclash.AndroidPlatform.initialize(application)` before calling
`Libclash.init(home, appVersion, sdkVersion, contentResolver)`.
The initializer delegates to `go.Seq.setContext`; existing Go-only callers
remain supported.
The AAR includes generated Java sources and JNI keep rules, with no Kotlin,
coroutines or serialization dependencies. Consumers provide their own models
and coroutine adapters. The old CMFA `Clash`/`Bridge` classes are not included.

- Go errors become Java exceptions. Asynchronous `Completion.complete` and
  `FetchCallback.complete` receive an empty string on success, otherwise an error.
  Callbacks run on worker threads; dispatch UI work as needed.
- Fetch task IDs must be unique while active. `cancelFetch` requests cancellation;
  completion still fires and must be awaited before reusing task resources.
  Cancellation of `content://` interrupts reads after descriptor acquisition;
  the synchronous resolver open itself cannot currently be interrupted.
- The fetch options JSON accepts a `requestHeaders` object of string names and
  values for the primary subscription, including `x-hwid`. A custom
  `Authorization` overrides URL Basic authentication. Providers use their own
  headers. Crossing origins strips the primary request headers for the rest of
  the redirect chain. HTTPS downgrades are rejected. The binding exposes
  `supportsSubscriptionRequestHeaders()` and the `subscriptionRequestHeaders`
  flag in its capabilities JSON.
- The app manages device identifiers.
  HWID refusal headers are checked before consuming the response body, including
  HTTP 200 denials. Completion errors use `HWID_NOT_SUPPORTED` or
  `HWID_LIMIT_REACHED`, which clients can localize.
- The primary HTTP subscription reports a `SubscriptionInfo` status when it
  returns `subscription-userinfo`, `profile-update-interval` or
  `content-disposition`. `subContentDisposition` carries the raw
  `Content-Disposition` value; clients decode the filename (for example to name
  a new profile). Providers never report it, and older bindings omit the field.
- Group delay calls return partial successes, matching the Clash HTTP API;
  an error is returned when no member succeeds.
- `startTun(fd, stack, gateway, portal, dns, congestionController,
  mtu, callback)` requires the VPN interface MTU from 1280 through 65535.
  Pass `ParcelFileDescriptor.fd` and close the original after the call on both
  success and failure. The core retains a duplicate until `stopTun`.
  Socket protection and UID callbacks must return promptly and must not call
  TUN stop methods. The shared `onTunFailure()` callback reports Meow TUN
  worker failures only.
- `congestionController` accepts `cubic`, `reno`, `bbr`, `bbr3`, or an empty
  string for the core default. It only takes effect with `stack = "mips"`.
  Other stacks ignore it. Invalid values throw an exception.
- `ContentResolver.openContent` transfers an opened descriptor to the core;
  use `detachFd()` here. The core closes it after reading.
- `subscribeLogcat` returns an idempotent, closable subscription. Close it when
  the consumer stops, including when no logs are arriving.
- `notifyInstalledAppsChanged` replaces the complete `uid:package` CSV snapshot
  used by Android PROCESS-NAME rules. Send it after initialization and package
  changes. `notifyDnsChanged` replaces the underlying non-VPN network's DNS
  servers as comma-separated `IP:port` endpoints (bracket IPv6 addresses).
  Send an empty string when no underlying DNS servers remain; never feed the
  VPN's own DNS endpoint back into this API. Both notifications are thread-safe.
- Traffic queries return separate 64-bit upload/download counters. Config,
  proxy, provider and connection queries retain JSON payloads. AGE decryption
  returns plaintext or throws an exception.

- `queryAutoSwitch()` and `patchAutoSwitch(settingsJSON)` mirror the
  [auto-switch](#auto-switch) Clash API endpoint for the embedded runtime.

The exported surface covers META's current configuration, subscription, TUN,
logging, traffic, proxy/provider, Android platform notifications and AGE
operations. Unused HTTP-forwarder, health-check and key-generation entry points
are omitted.

`Libclash.capabilities()` and authenticated `GET /asterisk/capabilities` expose
compiled capabilities, including supported TUN stacks, congestion controllers,
DNS options and connection tracking. `Libclash.diagnoseConfig(byte[])` returns
`[]` for a parseable Go profile and throws for malformed input. The Rust binding
uses the same API to report its [compatibility limits](../rust/README.md#capability-boundary).

### Controller extensions

Mihomo and Meow expose these operations over the existing Unix socket or
loopback controller. Send the usual controller credentials and
`X-Asterisk-Probe-Token` with the 64-digit hex token stored in
`<core-home>/proxy-ip-probe.token`.

- **Exit IP** (`proxyIpProbe: true`). Send `POST /asterisk/proxy-ip-probe`
  with an `outboundTag` and an HTTPS `url`. The core uses the group's
  current selection logic and returns `status` and, on success, the endpoint's
  response body in `response`.
- **DNS events** (`dnsEvents: 1`). Open `GET /asterisk/dns-events` for
  NDJSON. The stream replays up to 1,000 recent events from the running core,
  oldest first, then sends live events. Each event has `seq`, `time`,
  `delay`, `qname`, `qtype` and `status`. Times are in milliseconds.
  Replies add `rcode` and `answers`.
  A timed-out Mihomo query can include the SERVFAIL reply's `rcode`.
  `answerSource`, `upstream`, `uid`, `uidSource`, `route` and `outboundTag`
  are optional. `uidSource` is `socket` when connection ownership supplies a UID.
  UID attribution follows the core's `find-process-mode`. Background
  history uses existing connection metadata. Live UID lookups use a bounded
  wait and events can be published without a UID. Open the stream only while
  collecting. Delivery is best effort. Mihomo limits answers to 64 records
  or 8 KiB of uncompressed DNS record data.

### Tailscale management

AsteriskMETA shows the Tailscale button in Connection Monitor when the
bundled Mihomo core advertises version 1 or later of the `tailscale`
capability and the active proxy list includes a top-level Tailscale proxy
defined in the YAML profile. While the service is running, users can view
devices, check peer latency and switch exit nodes without editing the profile.

Use the same local controller and token with the proxy name from the profile.
Management requests leave idle proxies dormant.

- `GET /asterisk/tailscale/events?name=...` streams NDJSON snapshots until the
  runtime changes or the client disconnects. URL-encode the name. An idle
  proxy reports `Stopped` until Mihomo initializes its backend. An initialization
  failure reports `Unavailable` for that proxy.
- Snapshots contain `name`, `state`, `networkName`, `magicDnsSuffix`,
  `exitNodeId`, nullable `self` and `peers`.
  An unavailable exit retains its ID, or `unresolved` if only a preference is
  known. An empty ID means no exit is selected.
  Each peer has `id`, `hostName`, `dnsName`, `os`, `ips`, `online`,
  `exitNodeOption`, `lastSeen` and `keyExpiry` (Unix seconds, zero if unknown).
  Peers with expired keys are treated as offline.
- `POST /asterisk/tailscale` requires a running backend and a JSON body with
  `name`, `action` and `peerId` (the stable ID of an online peer).
  - `ping` returns `latencyMs`, `endpoint`, `peerRelay`, `derpRegionId` and
    `derpRegionCode`.
  - `exit` selects an eligible peer or clears the selection when `peerId` is
    empty. It returns `{}` on success. Follow the stream for the actual
    selection. This edits the running backend's preferences, which tsnet
    may write to its state directory. Mihomo applies the profile again on
    startup. The profile file stays unchanged.

## Standalone CLI

Enable native extraction in the app (`packaging.jniLibs.useLegacyPackaging = true`).
Run the launcher directly from `applicationInfo.nativeLibraryDir`:

```sh
/absolute/native/library/dir/libmihomo.so -v
/absolute/native/library/dir/libmihomo.so -d /absolute/home -f /absolute/config.yaml
```

The app supplies geodata and provider files. No launcher copying is needed.
`ANDROID_MIHOMO_LIBRARY` optionally selects an absolute shared-library path:
relative paths return 64, load failures return 70 and missing CLI ABI v1 returns
71. Use launcher and library from the same release. `AndroidMihomoCLI_v1` is for
standalone processes only; upstream commands may exit the process.

Arguments, standard streams, exit codes, signals and Clash API behavior follow
upstream Mihomo. An internal `ANDROID_MIHOMO_CLI` marker selects CLI behavior
before package initialization; applications must not set it. The bootstrap
restores environment settings, including `XDG_CONFIG_HOME`, `SAFE_PATHS`,
`GOGC`, `GOMEMLIMIT` and `GOMAXPROCS`. JNI retains Android embedding and socket
protection callbacks. Checked source overlays adapt the pinned upstream module;
they fail when expected source patterns change.

## ROOT system DNS integration

A running standalone CLI with effective UID 0 starts its own Java network
observer; JNI and CLI tool commands (`-v`, `-h`, `-t`) do not. The observer uses
ConnectivityManager / LinkProperties to supply physical-network DNS addresses.
Mihomo performs the DNS exchanges for `system`, including `direct-nameserver`
and `nameserver-policy`. The app and asteriskd do not relay DNS snapshots.

The build compiles `android/systemdns` with javac and SDK D8, then embeds
the single dex in the core library. At startup the core verifies and reuses
`<core-home>/system-dns-helper.dex`, or atomically replaces it from the embedded
bytes. The file is root-owned, mode 0400, and retained at exit with any ART
cache. No APK path or Gradle build is needed for the helper.

An anonymous socketpair carries version 1 address snapshots directly to the
core. Each launcher passes the child endpoint as fd 0 and fd 3;
no named DNS socket is created. Helper failure, including loss of the
connectivity service when system_server restarts, clears DNS and shuts the core
down gracefully with status 70. JNI continues to use `notifyDnsChanged` from its
host app.

Build with `scripts/build_go.py`.

## ROOT sleep support

Asteriskd queues the initial sleep state on the standalone ROOT CLI's private
Unix stream (`ASTERISK_POWER_FD`) before launch. The CLI never waits for it.
Byte `1` defers AutoSwitch rounds, periodic health checks and scheduled provider
and GEO updates. Byte `0` or a closed channel restores normal scheduling.
Missed health checks are discarded. Scheduled updates wait for resume and
follow Mihomo's timers and retry policy, even if a manual refresh ran during
sleep. An interrupted AutoSwitch scan lets pending network requests finish
and discards the incomplete selection decision. Initial
provider loading, user requests, dial-failure recovery, forwarding, DNS and
protocol keepalives stay available. JNI and unsupervised cores do not require
the stream.

## Auto-switch

The core can replace a failed node selected in a manual `select` group with a
healthy member of that group. It runs in the core for both JNI and CLI, so ROOT
operation needs no application process or Android service. Like `url-test` and
`fallback`, it changes only in-core selection: no ROOT, system or DNS resource
is touched. Configure it with the top-level key (upstream Mihomo ignores it):

```yaml
asterisk-auto-switch:
  enable: true
  groups: [Proxy]              # select groups only
  preferred-filter: "(?i)HK"   # regexp2, like a group filter; optional
  failure-threshold: 1         # 1-10 consecutive failures
  expected-delay: 0            # ms; stop a scan at the first delay below it, 0 tests all
  restore: false               # switch back once the original node recovers
  interval: 30                 # 10-3600 seconds between rounds
  url: https://www.gstatic.com/generate_204
  timeout: 5000                # 1000-30000 ms per test
  expected-status: ""
  concurrency: 5               # 1-32 candidate tests at once
```

Each round checks the selected node of every listed group. Only leaf nodes are
monitored; DIRECT/REJECT/PASS selections and nested groups are skipped. A
connection opened through that node and group since the previous check that has
received data counts as healthy without a probe (`inUse` in the group status),
so an actively used device sends no extra test traffic; otherwise the node is
probed with `url`. After
the threshold, healthy members matching `preferred-filter` are preferred,
otherwise any healthy member; the lowest delay wins within a tier. With a
nonzero `expected-delay`, the first member answering strictly below it wins
instead: members are probed fastest-last-result first, queued probes are
skipped and probes already in flight finish in the background. The selection
changes only if it is still the node that failed, so a manual choice made during
the scan wins. A switch updates the store-selected cache and closes connections
through the group. A scan that finds no healthy member is retried after 1, 2, 4
and then at most 8 failing rounds, so an offline device does not probe every node
each interval.

With `restore`, the node selected before the first automatic switch is probed
every round while the group still holds the automatic replacement (a further
automatic switch keeps the original). After 3 consecutive healthy probes it is
selected again, with the same compare-and-set, cache update and connection
close as a switch. Any other selection change abandons the restore. Pending
restores survive hot reloads while `restore` stays enabled, and the group
status reports them as `origin` and `originSuccesses`.

`GET /asterisk/auto-switch` (authenticated like other Clash API routes) returns
the active settings, their source (`config` or `control`), phase, next check
time, progress, per-group status and up to 100 newest-first events (`failed`,
`switched`, `no-replacement`, `selection-changed`, `restored`). Events stay in memory only.
`PATCH /asterisk/auto-switch` with the same JSON settings applies immediately.
The value survives hot profile reloads (`PUT /configs` or JNI load) and lasts
until the process exits or JNI `reset()`; the YAML value applies again only in a
new session. Each apply restarts failure counting. Invalid filters, status
ranges, or an enabled value without groups return 400.

## Upstream updates

The shared updater follows Mihomo stable releases and updates `go/go.mod` and
`go/go.sum` with a targeted `go get`. Source preparation applies the local
overlays against the pinned module; changed upstream patterns require review.
See the [project release workflow](../README.md#builds-and-releases).

## Tests

On a Linux host, run the Go behavior tests from the module directory:

```sh
cd go
go test ./native/autoswitch/... ./native/systemdns
```

From the repository root, run the shared Java API smoke against the Go AAR:

```sh
python android/tools/test_compat.py --serial DEVICE --core mihomo --aar libclash.aar --bindings-only
```

For the real ROOT DNS observer, network loss/recovery and process lifecycle,
use a rootable AVD and the helper DEX retained by `--work-dir`:

```sh
python android/tools/test_root_system_dns_core.py --core mihomo --serial AVD --aar libclash.aar --dex WORK_DIR/androidlibclash-staging/system-dns-dex/classes.dex
```
