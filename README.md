# AndroidLibClashLite

Choose **one AAR**. Both provide `libclash.Libclash` and a standalone launcher.

| Build guide | AAR | JNI library | Launcher | VPN stacks | ROOT modes |
| --- | --- | --- | --- | --- | --- |
| [Mihomo](go/README.md) | `libclash.aar` | `libgojni.so` | `libmihomo.so` | system, gvisor, mixed, mips | TPROXY, TUN |
| [Meow](rust/README.md) | `libclash-rs.aar` | `librsjni.so` | `libmeow.so` | lwIP | TPROXY |

## Android integration

Add `implementation(files("libs/libclash.aar"))` to the app's dependencies
(use `libclash-rs.aar` for Meow). Set `android.packaging.jniLibs.useLegacyPackaging = true`
for imports, Meow validation and CLI sessions.

Initialize once with an absolute home path and a `libclash.ContentResolver`.

```kotlin
libclash.AndroidPlatform.initialize(application)
libclash.Libclash.init(home, appVersion, sdkVersion, contentResolver)
```

Keep blocking calls off the UI thread. Completion callbacks receive an empty
error string on success. Close unused log subscriptions.

## Profile preparation and import

Call `prepareProfile(callback, taskId, directory, url, optionsJson)` in a private
directory. An empty URL reads `config.yaml`. Downloads replace it atomically
before validation, so failed validation leaves the input available for editing.
After `cancelProfilePreparation(taskId)`, await completion before cleanup or ID reuse.

Pass `{}` for defaults. Preparation ignores session overrides and keys.

| Option | Scope |
| --- | --- |
| `ageKey` | Current request. Pass `CLASH_AGE_SECRET_KEY` to the child process. |
| `proxy` | SOCKS5 `host`, `port` and optional `username` and `password`. |
| `prefetchProviders` | Best-effort download of missing files through the request proxy. Off by default. |
| `userAgent`, `requestHeaders` | Primary subscription. Cross-origin redirects drop custom headers. HTTPS downgrades fail. |

For routed imports, run the launcher as the app user with
`--prepare-providers <directory>`. The child uses the profile's DNS, routes
and provider headers. Place `providers.json` beside `config.yaml` in dependency order.

```json
[{"kind":"Proxy","name":"Nodes"},{"kind":"Rule","name":"Sites"}]
```

Read lines beginning with `provider` and a tab. Each JSON record contains
`kind`, `name` and `error`. Missing records or nonempty errors indicate failure.
Keep files for retries and publish successful downloads after confirmation.

## Embedded session

| Operation | Contract |
| --- | --- |
| Load | `load(callback, directory)` reads `config.yaml`. `loadFromBytes(callback, directory, content)` preserves it. |
| Overrides | `writeSessionOverride(json)` affects future loads. Clear with `{}`. `reset()` clears overrides and the key from `setAgeSecretKey`. |
| Apps | Send the full `uid:package` CSV to `notifyInstalledAppsChanged` on startup and changes. |
| DNS | Pass physical DNS endpoints to `notifyDnsChanged`, e.g. `192.0.2.1:53,[2001:db8::1]:53`. Exclude VPN DNS. Send `""` to clear. |
| VPN | Install protection with `startTunContext(callback)`. Pass `ParcelFileDescriptor.fd` and MTU 1280–65535 to `startTun`. Close the original FD even on failure. |
| Content | Return `detachFd()` from `ContentResolver.openContent`. The core closes the descriptor. |
| Memory | `queryMemory()` returns process RSS in bytes. Mihomo currently labels this metric as `goHeap` in `capabilities()`. |
| Cleanup | Call `stopTun()` or, for protection alone, `stopTunContext()` outside TUN callbacks. |

## Controller extensions

Use controller authentication. Exit IP, DNS events and [Tailscale](go/README.md#tailscale-management)
also require a Unix socket or loopback and the `X-Asterisk-Probe-Token` header
from `<core-home>/proxy-ip-probe.token`.

| Route | Purpose |
| --- | --- |
| `GET /asterisk/capabilities` | Compiled features, also available via `Libclash.capabilities()`. |
| `GET` or `PATCH /asterisk/auto-switch` | Read or override [auto-switch settings](go/README.md#auto-switch). |
| `POST /asterisk/proxy-ip-probe` | Send `outboundTag` and an HTTPS `url`. Returns `status` and, on success, `response`. |
| `GET /asterisk/dns-events` | NDJSON with up to 1,000 recent events followed by live events. |

## Standalone CLI

Run the launcher from `applicationInfo.nativeLibraryDir` beside its JNI library.
Use `-d <home> -f <config.yaml>` with absolute paths. Add `-t` to validate only.
The ROOT runtime starts its own DNS observer and exits with status 70 if it fails.
On `ASTERISK_POWER_FD`, byte `1` defers scheduled checks and updates.
Byte `0` or closing the stream resumes them.

## Builds and releases

Set `JAVA_HOME` (JDK 21+), `ANDROID_HOME` (SDK 37.0, Build Tools 37.0.0)
and `ANDROID_NDK_HOME` (28.2.13676358). Both builds produce an AAR and a
`-sources.jar` for API 26 with 16 KB ELF alignment. Use `--arch amd64` for
x86_64 or omit it for all four ABIs.

[main.yml](.github/workflows/main.yml) builds both cores. Publish or retry
using the same tag for the workflow ref and `release_tag`.
[tidy.yml](.github/workflows/tidy.yml) checks stable releases daily.
Preview updates with `python scripts/check_upstream.py` (Python 3.12+).
Use `--apply` to update pins, then run the [Go](go/README.md#tests) and
[Rust](rust/README.md#upstream-updates) checks.

## License

[LGPL-3.0](LICENSE) covers original contributions. Third-party licenses still apply.
