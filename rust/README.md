# Meow / Rust

[Android integration](../README.md#android-integration) · [Standalone CLI](../README.md#standalone-cli) · [Mihomo](../go/README.md)

## Build

Use the [Android toolchain](../README.md#builds-and-releases), Python 3.12+,
Git, rustup, CMake 3.x, Ninja and host libclang. Windows also needs a host
linker and `LIBCLANG_PATH` pointing to the directory containing `libclang.dll`.

Install the targets for the [pinned toolchain](rust-toolchain.toml) and build from the repository root.

```sh
(cd rust && rustup target add armv7-linux-androideabi aarch64-linux-android i686-linux-android x86_64-linux-android)
python scripts/build_rust.py
```

Use `--profile debug` for a debug build or `--check` for type checking.
The build applies [Android patches](patches/) to the [pinned revision](upstream.json)
in `rust/.upstream/`. Before invoking Cargo directly, run
`python scripts/prepare_rust.py`. Add `--source PATH` to use a local checkout.

## Android API

- [Profile validation](../README.md#profile-preparation-and-import) runs
  `libmeow.so -t` in a child process. The active session keeps running.
- `load` and `loadFromBytes` rebuild listeners and close active connections.
  They retain the VPN descriptor and MTU. Failed loads restore the previous config.
- `startTun` uses lwIP for an empty stack name, `system` or `lwip`.
  Unsupported tuning values produce a warning. On fatal worker failure, the
  core closes its FD and calls `onTunFailure()`. Schedule cleanup on another thread.
- The DNS argument accepts comma-separated IPs. An empty string disables
  interception. `0.0.0.0` intercepts all TCP and UDP port 53 traffic.
- JNI sends controller requests in-process. If you enable `external-ui`, use
  a dedicated directory of public files. Meow serves it at `/ui/` without authentication.

## Capability boundary

| Feature | Meow behavior |
| --- | --- |
| Diagnostics | `diagnoseConfig(bytes)` reports ignored options as JSON warnings with `code`, `field` and `message`. Use `prepareProfile` for validation. |
| AGE | Supports X25519 identities. Hybrid identities require Mihomo. |
| Geodata | GeoIP uses MMDB. GeoSite accepts DAT or MRS. |
| DNS | `system` uses physical network DNS. Network changes invalidate cached replies and pooled connections. |
| Delay tests | HEAD probes accept any HTTP status by default. Set `expected-status: 200-299` to require success. |
| ECH | TLS nodes resolve DNS-backed ECH on first use and retry failed lookups on the next dial. Shadowsocks plugins resolve it during loading. |
| Auto-switch | Uses the [shared settings](../go/README.md#auto-switch) with `fancy-regex` filters. `POST /api/config/save` preserves configured settings and excludes temporary overrides. |

## ROOT TPROXY

Use `tproxy-port: 9898` for dual-stack TCP and UDP. The supervisor must provide
TPROXY rules, policy routes and outbound exemptions. Named TPROXY listeners
default to `firewall: false` and reject `true`. ROOT TUN is unsupported.
JNI VPN sessions use `startTun`.

`PUT /configs` reloads routing, DNS and providers in place. Changes to listeners,
controller, secret, external UI, inbound authentication, sniffer or TCP
keepalive settings return HTTP 409 with `RESTART_REQUIRED`, even with `force=true`.
The running configuration stays intact. Restart the CLI to apply those changes.

## Tests

Run the Linux host tests and Android facade smoke from the repository root.
The Android test defaults to x86_64. Use `--abi` for another architecture
or `--bindings-only` for the shared API smoke.

```sh
python scripts/prepare_rust.py
(cd rust && cargo test --locked)
python android/tools/test_compat.py --serial DEVICE --aar libclash-rs.aar
```

For ROOT DNS, build with `--work-dir DIR` and use a rootable AVD.

```sh
python android/tools/test_root_system_dns_core.py --core meow --serial AVD --aar libclash-rs.aar --dex DIR/system-dns-dex/classes.dex
```

For TPROXY, run [test_tproxy.sh](tools/test_tproxy.sh) with the Android test
binary in a disposable network namespace using `unshare -n`.

## Upstream updates

After [updating the pin](../README.md#builds-and-releases), review patch
conflicts against the new revision. Refresh [Cargo.lock](Cargo.lock) and verify
the build from the repository root.

```sh
(cd rust && cargo check && cargo fmt --all -- --check && cargo test --locked)
```
