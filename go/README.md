# Mihomo / Go

[Android integration](../README.md#android-integration) · [Standalone CLI](../README.md#standalone-cli) · [Meow](../rust/README.md)

## Build

Use the [Android toolchain](../README.md#builds-and-releases), Python 3.10+
and the Go version in [go.mod](go.mod). Run the build from the repository root.

```sh
python scripts/build_go.py
```

[prepare_go.py](../scripts/prepare_go.py) applies checked source overlays to
a staged copy of Mihomo. If the upstream code changes, review the failed
match and the corresponding `.go.txt` helper in [native](native/).
Use `--work-dir DIR` to inspect `DIR/androidlibclash-staging/overlay.json`.

## Runtime

- `startTun` accepts `system`, `gvisor`, `mixed` and `mips`. Only `mips` uses the
  congestion controller. Choose `cubic`, `reno`, `bbr`, `bbr3` or an empty string
  for the default.
- `diagnoseConfig(bytes)` returns `[]` for parseable profiles. Use
  [profile preparation](../README.md#profile-preparation-and-import) for validation.
  Cancellation can interrupt a `content://` read after the resolver opens the FD.
- `libmihomo.so` loads the adjacent `libgojni.so`. Use `ANDROID_MIHOMO_LIBRARY`
  only for an absolute library path. The launcher sets `ANDROID_MIHOMO_CLI` internally.
- The ROOT observer supplies physical DNS for `system`, including
  `direct-nameserver` and `nameserver-policy`. Sleep hints also defer GEO updates.
- [DNS events](native/dnsevents/events.go) include up to 64 answers or 8 KiB of
  record data per reply.
- AGE accepts X25519 and hybrid identities.

## Auto-switch

Both cores support the top-level `asterisk-auto-switch` key for `select` groups.

```yaml
asterisk-auto-switch:
  enable: true
  groups: [Proxy]
  interval: 30
  timeout: 5000
  failure-threshold: 1
  restore: false
```

`interval` is in seconds and `timeout` in milliseconds. After consecutive failures,
the fastest healthy candidate wins within the preferred tier. A positive
`expected-delay` accepts the first response below that many milliseconds.
Manual selections take priority. With `restore`, three successful checks
restore the original node. See [settings and limits](native/autoswitch/option/option.go).

Use `queryAutoSwitch()` and `patchAutoSwitch(settingsJSON)` or the
[controller](../README.md#controller-extensions). Send the inner settings object.
Overrides survive hot reloads and clear on reset or process exit.

## Tailscale management

For `tailscale: 1`, use the [local controller credentials](../README.md#controller-extensions)
and a top-level Tailscale proxy name. Queries leave idle proxies dormant.

- `GET /asterisk/tailscale/events?name=...` streams [NDJSON snapshots](native/tailscale/status.go).
  URL-encode the name. `Stopped` means idle and `Unavailable` indicates a failed backend.
- `POST /asterisk/tailscale` takes `name`, `action` and `peerId`. Use `ping` for
  latency or `exit` to select an exit node. An empty `peerId` clears the exit.
  Follow the stream to confirm the change. The YAML file stays unchanged.

## Tests

Run the Linux host tests and the Android binding smoke from the repository root.

```sh
(cd go && go test ./native/autoswitch/... ./native/systemdns)
python android/tools/test_compat.py --serial DEVICE --core mihomo --aar libclash.aar --bindings-only
```

For the ROOT DNS observer, build with `--work-dir DIR` and use a rootable AVD.

```sh
python android/tools/test_root_system_dns_core.py --core mihomo --serial AVD --aar libclash.aar --dex DIR/androidlibclash-staging/system-dns-dex/classes.dex
```
