# Copyright 2026, Asterisk4Magisk contributors
# SPDX-License-Identifier: LGPL-3.0

"""Prepare Mihomo/Go sources and CLI/CMFA overlays without editing pinned upstream."""
import json
import re
import shutil
import textwrap


def replace_checked(text, old, new, count=1):
    actual = text.count(old)
    if actual != count:
        raise ValueError(f'Upstream changed: expected {count} occurrences of {old!r}, found {actual}')
    return text.replace(old, new)


def prepare_sources(repo, work, core):
    source = work / 'source'
    source.mkdir(exist_ok=True)
    for folder in ('native', 'environment'):
        shutil.copytree(repo / folder, source / folder, dirs_exist_ok=True)
    for name in ('go.mod', 'go.sum'):
        shutil.copyfile(repo / name, source / name)
    for name in repo.glob('libclash*.go'):
        shutil.copyfile(name, source / name.name)
    main = (core / 'main.go').read_text(encoding='utf-8')
    main = replace_checked(main, 'func init() {', 'func initMihomoCLI() {')
    main = replace_checked(main, 'func main() {', 'func mihomoCLIMain() {')
    main = replace_checked(main, '\tif geodataMode {',
                           '\tif !testConfig {\n'
                           '\t\tstopRuntimeServices := startRuntimeServices(C.Path.HomeDir())\n'
                           '\t\tdefer stopRuntimeServices()\n'
                           '\t}\n\n\tif geodataMode {')
    cli = work / 'cli'
    cli.mkdir(exist_ok=True)
    (cli / 'mihomo_cli.go').write_text(main, encoding='utf-8')
    shutil.copyfile(repo / 'native/cli/export.go.txt', cli / 'cli_export.go')
    shutil.copyfile(repo / 'native/cli/prepare.go.txt', cli / 'cli_prepare.go')

    patches = {}

    def patch(name, old, new, count=1):
        text = patches[name] if name in patches else (core / name).read_text(encoding='utf-8')
        patches[name] = replace_checked(text, old, new, count)

    patch_proxy_ip(patch, core)
    patch_dns_events(patch)
    patch_background_tasks(patch)
    # Carry usage between the child and the runtime without sharing cache.db.
    patch('adapter/provider/provider.go', 'cachefile.Cache().GetSubscriptionInfo(pp.Name())',
          'pp.subscriptionUsage(cachefile.Cache())')
    patch('adapter/provider/provider.go', 'cachefile.Cache().SetSubscriptionInfo(name, subscriptionInfo)',
          'saveSubscriptionUsage(cachefile.Cache(), name, httpVehicle.Path(), subscriptionInfo)')
    # Empty groups must not silently send a named provider download direct.
    patch('adapter/outboundgroup/groupbase.go', 'gb.EmptyFallback()', 'providerFallback(gb.EmptyFallback())')
    # tsnet sends sign-in URLs to the user and debug loggers.
    for level in ('Infoln', 'Debugln'):
        patch('adapter/outbound/tailscale.go',
              f'log.{level}("[Tailscale](%s) %s", option.Name, fmt.Sprintf(format, args...))',
              f'log.{level}("[Tailscale](%s) %s", option.Name, safeTailscaleLog(option.AuthKey, format, args...))')

    patch('listener/socks/tcp.go', '\tcase socks5.Version:\n',
          '\tcase FlowHeaderByte:\n\t\tHandleFlow(bufConn, tunnel, store, additions...)\n\tcase socks5.Version:\n')
    patch('listener/mixed/mixed.go', '\tcase socks5.Version:\n',
          '\tcase socks.FlowHeaderByte:\n\t\tsocks.HandleFlow(bufConn, tunnel, store, additions...)\n\tcase socks5.Version:\n')
    patch('listener/socks/udp.go', 'import (',
          'import (\n\t"github.com/metacubex/mihomo/common/pool"')
    patch('listener/socks/udp.go', '\tconn := N.NewEnhancePacketConn(l)',
          '\tlistenerID := nextFlowListener.Add(1)\n\tconn := N.NewEnhancePacketConn(l)')
    patch('listener/socks/udp.go', '\tgo func() {\n\t\tfor {',
          '\tgo func() {\n'
          '\t\tvar flowScratch []byte\n'
          '\t\tdefer func() { _ = pool.Put(flowScratch) }()\n'
          '\t\tfor {')
    patch('listener/socks/udp.go', 'data, put, remoteAddr, err := conn.WaitReadFrom()',
          'data, put, remoteAddr, err := readFlowUDP(l, conn, config.AuthStore, &flowScratch)')
    patch('listener/socks/udp.go', '\t\t\thandleSocksUDP(l, tunnel, data, put, remoteAddr, additions...)',
          '\t\t\tif len(data) > 0 && data[0] == FlowHeaderByte {\n'
          '\t\t\t\thandleFlowUDP(l, tunnel, data, put, remoteAddr, config.AuthStore, listenerID, additions...)\n'
          '\t\t\t} else { handleSocksUDP(l, tunnel, data, put, remoteAddr, additions...) }')
    patch('constant/metadata.go', 'func (m *Metadata) SourceValid() bool {',
          '''// UDPSourceKey identifies the client for XUDP resumption.
func (m *Metadata) UDPSourceKey() string {
	if source, ok := m.RawSrcAddr.(interface{ BridgeUDPKey() string }); ok {
		return source.BridgeUDPKey()
	}
	return m.SourceAddress()
}

func (m *Metadata) SourceValid() bool {''')
    patch('constant/adapters.go',
          'func NewPacketAdapter(packet UDPPacket, metadata *Metadata) PacketAdapter {',
          'func NewPacketAdapter(packet UDPPacket, metadata *Metadata) PacketAdapter {\n'
          '\tif source, ok := metadata.RawSrcAddr.(interface{ BridgeUDPKey() string }); ok {\n'
          '\t\treturn &packetAdapter{packet, metadata, source.BridgeUDPKey()}\n\t}')
    for protocol in ('vless', 'vmess'):
        patch(f'adapter/outbound/{protocol}.go', 'utils.GlobalID(metadata.SourceAddress())',
              'utils.GlobalID(metadata.UDPSourceKey())')
    # UDP already retains the original destination. Capture TCP's before
    # sniffing or fake-IP resolution can replace it.
    patch('adapter/inbound/socket.go', '\tmetadata.Type = source\n',
          '\tmetadata.Type = source\n'
          '\tif source == C.TPROXY {\n\t\tmetadata.RawDstAddr = conn.LocalAddr()\n\t}\n')
    patch('constant/rule.go', '\tFindProcess   func()\n',
          '\tFindProcess   func()\n\tFindProcessPath func()\n')
    patch('tunnel/tunnel.go', '\thelper := C.RuleMatchHelper{\n',
          '\tvar lookupPath func()\n\thelper := C.RuleMatchHelper{\n'
          '\t\tFindProcessPath: func() {\n'
          '\t\t\tif lookupPath != nil {\n\t\t\t\tlookupPath()\n\t\t\t\tlookupPath = nil\n\t\t\t}\n\t\t},\n')
    patch('tunnel/tunnel.go', '\t\t\t\tattemptProcessLookup = false\n',
          '\t\t\t\tattemptProcessLookup = false\n'
          '\t\t\t\tif path, handled := process.AsteriskFlowOwner(metadata); handled {\n'
          '\t\t\t\t\tlookupPath = path\n\t\t\t\t\treturn\n\t\t\t\t}\n')
    patch('rules/common/process.go', '\t\ttarget = metadata.Process\n',
          '\t\tif metadata.Process == "" && helper.FindProcessPath != nil {\n'
          '\t\t\thelper.FindProcessPath()\n\t\t}\n\t\ttarget = metadata.Process\n')
    patch('rules/common/process.go', '\t\ttarget = metadata.ProcessPath\n',
          '\t\tif helper.FindProcessPath != nil {\n'
          '\t\t\thelper.FindProcessPath()\n\t\t}\n\t\ttarget = metadata.ProcessPath\n')
    patch('rules/common/uid.go', 'import (', 'import (\n\t"cfa/native/flowmeta"\n')
    patch('rules/common/uid.go', '\tif helper.FindProcess != nil {',
          '\t_, bridged := metadata.RawSrcAddr.(interface{ FlowUID() uint32 })\n'
          '\tif helper.FindProcess != nil && (!bridged || metadata.Uid == flowmeta.UnknownUID) {')
    patch('rules/common/uid.go', '\tif metadata.Uid != 0 {',
          '\tvalid := metadata.Uid != 0\n'
          '\tif bridged {\n\t\tvalid = metadata.Uid != flowmeta.UnknownUID\n\t}\n'
          '\tif valid {')
    # Manual JNI/API group tests use the caller's URL. Background health checks
    # and automatic selection keep the group's configured testUrl.
    patch('adapter/outboundgroup/urltest.go',
          '\treturn u.GroupBase.URLTest(ctx, u.testUrl, expectedStatus)',
          '\tif url == "" {\n\t\turl = u.testUrl\n\t}\n'
          '\treturn u.GroupBase.URLTest(ctx, url, expectedStatus)')

    # A single binary must support both Android embedding and standalone ROOT.
    patch('constant/features/cmfa.go', 'const CMFA = true',
          'import "cfa/environment"\n\nvar CMFA = !environment.IsCLI')
    patch('hub/route/patch_android.go', 'package route',
          'package route\n\nimport "cfa/environment"')
    patch('hub/route/patch_android.go', 'SetEmbedMode(true)', 'SetEmbedMode(!environment.IsCLI)')
    patch('listener/sing_tun/server_android.go', '//go:build android && !cmfa', '//go:build android')
    patch('listener/sing_tun/server_android.go',
          'func (l *Listener) buildAndroidRules(tunOptions *tun.Options) error {',
          'func (l *Listener) buildAndroidRules(tunOptions *tun.Options) error {\n'
          '\tif features.CMFA { return nil }')
    patch('listener/sing_tun/server_notandroid.go', '//go:build !android || cmfa', '//go:build !android')
    # Borrow Android's VPN descriptor. Duplicate only when sing-tun adopts it,
    # so early validation errors cannot leak a duplicate or close the caller's fd.
    patch('listener/sing_tun/server_notwindows.go', 'import (',
          'import (\n\t"github.com/metacubex/mihomo/constant/features"\n\t"golang.org/x/sys/unix"')
    patch('listener/sing_tun/server_notwindows.go', '\treturn tun.New(options)',
          '\tif features.CMFA && options.FileDescriptor > 0 {\n'
          '\t\tfd, err := unix.FcntlInt(uintptr(options.FileDescriptor), unix.F_DUPFD_CLOEXEC, 1)\n'
          '\t\tif err != nil { return nil, err }\n'
          '\t\toptions.FileDescriptor = fd\n'
          '\t\tdevice, err := tun.New(options)\n'
          '\t\tif err != nil { _ = unix.Close(fd) }\n'
          '\t\treturn device, err\n'
          '\t}\n\treturn tun.New(options)')
    # Compile both DNS implementations, keeping the CMFA callback-based one for JNI.
    patch('dns/system_common.go', '//go:build !(android && cmfa)', '//go:build android && cmfa')
    patch('dns/system_common.go', 'func (c *systemClient) getDnsClients()',
          'func (c *systemClient) getNativeDnsClients()')
    patch('dns/system_common.go', 'func (c *systemClient) ResetConnection()',
          'func (c *systemClient) resetNativeConnection()')
    patch('dns/patch_android.go', 'package dns',
          'package dns\n\nimport "cfa/environment"\nimport "github.com/metacubex/mihomo/constant/features"\nimport "sync/atomic"')
    # Android network notifications race DNS exchanges and connection resets.
    # Publish immutable slices so workers can retain a consistent snapshot.
    patch('dns/patch_android.go', 'var systemResolver []dnsClient',
          'var systemResolver atomic.Pointer[[]dnsClient]\n\n'
          'func systemResolverSnapshot() []dnsClient {\n'
          '\tif clients := systemResolver.Load(); clients != nil { return *clients }\n'
          '\treturn nil\n}')
    patch('dns/patch_android.go',
          '\tif len(addr) == 0 {\n\t\tsystemResolver = nil\n\t}', '')
    patch('dns/patch_android.go', '\tsystemResolver = transform(ns, nil)',
          '\tclients := transform(ns, nil)\n\tsystemResolver.Store(&clients)')
    patch('dns/patch_android.go', '\treturn systemResolver, nil',
          '\treturn systemResolverSnapshot(), nil')
    patch('dns/patch_android.go', '\tfor _, r := range systemResolver {',
          '\tfor _, r := range systemResolverSnapshot() {')
    patch('dns/patch_android.go', 'func (c *systemClient) getDnsClients() ([]dnsClient, error) {',
          'func (c *systemClient) getDnsClients() ([]dnsClient, error) {\n'
          '\tif !features.CMFA && !environment.ManagedSystemDNS() { return c.getNativeDnsClients() }')
    patch('dns/patch_android.go', 'func (c *systemClient) ResetConnection() {',
          'func (c *systemClient) ResetConnection() {\n'
          '\tif !features.CMFA && !environment.ManagedSystemDNS() { c.resetNativeConnection(); return }')
    # Carry the top-level asterisk-auto-switch key through both JNI and CLI
    # configuration applies, including hot profile reloads.
    patch('config/config.go', 'package config\n',
          'package config\n\nimport autoswitchoption "cfa/native/autoswitch/option"\n')
    patch('config/config.go',
          '\tClashForAndroid RawClashForAndroid `yaml:"clash-for-android" json:"clash-for-android"`\n',
          '\tClashForAndroid RawClashForAndroid `yaml:"clash-for-android" json:"clash-for-android"`\n'
          '\tAsteriskAutoSwitch autoswitchoption.Settings `yaml:"asterisk-auto-switch" json:"asterisk-auto-switch"`\n')
    patch('config/config.go', '\tSniffer       *sniffer.Config\n\tTLS           *TLS\n}',
          '\tSniffer       *sniffer.Config\n\tTLS           *TLS\n'
          '\tAsteriskAutoSwitch autoswitchoption.Settings\n}')
    patch('config/config.go', '\tconfig := &Config{}\n',
          '\tconfig := &Config{AsteriskAutoSwitch: rawCfg.AsteriskAutoSwitch}\n')
    patch('hub/executor/executor.go', '\t"github.com/metacubex/mihomo/tunnel"\n)',
          '\t"github.com/metacubex/mihomo/tunnel"\n\n\t"cfa/native/autoswitch"\n)')
    patch('hub/executor/executor.go', '\ttunnel.OnRunning()\n',
          '\ttunnel.OnRunning()\n\tautoswitch.Apply(cfg.AsteriskAutoSwitch)\n')
    # Stamp log events when they are created; a subscriber-side clock would
    # include queueing delay.
    patch('log/log.go', '\t"os"\n', '\t"os"\n\t"time"\n')
    patch('log/log.go', '\tPayload  string\n}', '\tPayload  string\n\tTime     time.Time\n}')
    patch('log/log.go', '\t\tPayload:  fmt.Sprintf(format, v...),\n',
          '\t\tPayload:  fmt.Sprintf(format, v...),\n\t\tTime:     time.Now(),\n')

    # Dependencies enforce ordering before even package-level cached env settings.
    replacements = {}
    for original in core.rglob('*.go'):
        if original.name.endswith('_test.go'):
            continue
        relative = original.relative_to(core)
        name = relative.as_posix()
        text = patches.get(name, original.read_text(encoding='utf-8'))
        reads_env = re.search(r'os\.(?:Getenv|LookupEnv)\(', text)
        if not reads_env and name not in patches:
            continue
        if reads_env:
            text, count = re.subn(r'(?m)^(package \w+)\s*$',
                                 r'\1\n\nimport _ "cfa/environment"', text, count=1)
            if count != 1:
                raise ValueError(f'Cannot insert environment bootstrap: {relative}')
        replacement = work / 'overlay' / relative
        replacement.parent.mkdir(parents=True, exist_ok=True)
        replacement.write_text(text, encoding='utf-8')
        replacements[str(original)] = str(replacement)
    # Compile helpers in their owning packages without rewriting upstream bodies.
    for relative, template in {
        'component/profile/cachefile/asterisk_reset.go': 'profilecache/cachefile_reset.go.txt',
        'adapter/outbound/asterisk_tailscale.go': 'tailscale/outbound.go.txt',
        'listener/socks/asterisk_flow.go': 'flowmeta/mihomo.go.txt',
        'component/process/asterisk_flow.go': 'flowmeta/asterisk_flow.go.txt',
        'component/process/asterisk_flow_android.go': 'flowmeta/asterisk_flow_android.go.txt',
        'hub/executor/asterisk_routing.go': 'cli/routing.go.txt',
        'adapter/provider/asterisk_usage.go': 'provider/usage.go.txt',
        'adapter/outboundgroup/asterisk_fallback.go': 'provider/fallback.go.txt',
        'adapter/outboundgroup/asterisk_probe.go': 'proxyip/group.go.txt',
        'common/lru/asterisk_peek.go': 'proxyip/peek.go.txt',
        'dns/asterisk_events.go': 'dnsevents/resolver.go.txt',
        'tunnel/asterisk_dns.go': 'dnsevents/dialer.go.txt',
    }.items():
        target = core / relative
        if target.exists():
            raise ValueError(f'Upstream changed: {relative} now exists')
        replacement = work / 'overlay' / relative
        replacement.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo / 'native' / template, replacement)
        replacements[str(target)] = str(replacement)
    overlay = work / 'overlay.json'
    overlay.write_text(json.dumps({'Replace': replacements}), encoding='utf-8')
    return source, overlay


def patch_background_tasks(patch):
    # Touch only automatic scheduling. Initial data, explicit API calls and
    # recovery health checks on failed dials use the original direct paths.
    health = 'adapter/provider/healthcheck.go'
    fetcher = 'component/resource/fetcher.go'
    geo = 'component/updater/update_geo.go'
    for path in (health, fetcher, geo):
        patch(path, 'import (', 'import (\n\t"cfa/native/powerhint"')

    # Discard missed probes without restarting the clock at each maintenance window.
    patch(health, '\tfor {\n\t\tselect {\n\t\tcase <-ticker.C:',
          '\tdefer ticker.Stop()\n\tfor powerhint.NextCheck(ticker.C, hc.ctx.Done()) {')
    patch(health, '\n\t\tcase <-hc.ctx.Done():\n\t\t\tticker.Stop()\n\t\t\treturn\n\t\t}', '')

    # A forced refresh already covers the expired timer. Let upstream shorten
    # the next interval on failure using its normal retry backoff.
    patch(fetcher, 'if forceUpdate {',
          'if forceUpdate && powerhint.Wait(f.ctx) {\n\t\tinitialInterval = f.interval')
    patch(fetcher, 'case <-timer.C:',
          'case <-timer.C:\n\t\t\tif !powerhint.Wait(f.ctx) { return }')
    patch(geo, 'if lastUpdate.Add(time.Duration(updateInterval) * time.Hour).Before(time.Now()) {',
          'if lastUpdate.Add(time.Duration(updateInterval) * time.Hour).Before(time.Now()) {\n'
          '\t\t\tpowerhint.Wait(context.Background())')
    patch(geo, 'for range ticker.C {',
          'for range ticker.C {\n\t\t\tpowerhint.Wait(context.Background())')


def patch_proxy_ip(patch, core):
    groups = 'adapter/outboundgroup/'
    # Branch at the dial entry points, before touching providers, failure
    # counters or handshake callbacks. Ordinary dials keep the upstream body.
    for name, receiver in (('selector', 's'), ('fallback', 'f'), ('urltest', 'u'), ('loadbalance', 'lb')):
        path = groups + name + '.go'
        source = (core / path).read_text(encoding='utf-8')
        patch(path, 'import (', 'import (\n\t"cfa/native/proxyip"')
        for method, probe in (('DialContext', 'dialProbe'), ('ListenPacketContext', 'listenProbe')):
            prefix = rf'^func \({receiver} \*\w+\) {method}\(ctx context\.Context, metadata \*C\.Metadata\)'
            signatures = re.findall(prefix + r' .* \{$', source, re.M)
            if len(signatures) != 1:
                raise ValueError(f'Upstream changed: expected one {method} in {path}')
            signature = signatures[0]
            patch(path, signature, signature + '\n\tif proxyip.ReadOnly(ctx) {\n'
                  f'\t\treturn {probe}(ctx, metadata, {receiver})\n\t}}')

    base = groups + 'groupbase.go'
    patch(base, 'func (gb *GroupBase) GetProxies(touch bool) []C.Proxy {',
          'func (gb *GroupBase) GetProxies(touch bool) []C.Proxy {\n'
          '\treturn gb.groupProxies(touch, true)\n}\n\n'
          'func (gb *GroupBase) groupProxies(touch, cache bool) []C.Proxy {')
    patch(base, '\tproviderVersions := make([]uint32, len(gb.providers))',
          '\thasUnloadedProvider := false\n\tproviderVersions := make([]uint32, len(gb.providers))')
    patch(base, '\t\tproviderVersions[i] = pd.Version()',
          '\t\tproviderVersions[i] = pd.Version()\n'
          '\t\tif !cache && providerVersions[i] == 0 && pd.VehicleType() != P.Compatible {\n'
          '\t\t\thasUnloadedProvider = true\n\t\t}')
    patch(base, '\tif len(proxies) == 0 {',
          '\tif len(proxies) == 0 {\n\t\tif hasUnloadedProvider {\n\t\t\treturn nil\n\t\t}')
    patch(base, '\tgb.providerVersions = providerVersions\n\tgb.providerProxies = proxies',
          '\tif cache {\n\t\tgb.providerVersions = providerVersions\n'
          '\t\tgb.providerProxies = proxies\n\t}')

    selector = groups + 'selector.go'
    fallback = groups + 'fallback.go'
    urltest = groups + 'urltest.go'
    for path in (selector, fallback, urltest):
        patch(path, '\tC "github.com/metacubex/mihomo/constant"',
              '\t"github.com/metacubex/mihomo/common/atomic"\n'
              '\tC "github.com/metacubex/mihomo/constant"')
    patch(selector, 'selected   string', 'selected   atomic.TypedValue[string]')
    patch(selector, 'selected:   selectorOption.DefaultSelected,',
          'selected:   atomic.NewTypedValue(selectorOption.DefaultSelected),')
    patch(selector, '\t\t\ts.selected = name', '\t\t\ts.selected.Store(name)')
    patch(selector, '\ts.selected = name', '\ts.selected.Store(name)')
    patch(selector, '\tproxies := s.GetProxies(touch)\n\tfor _, proxy := range proxies {\n'
          '\t\tif proxy.Name() == s.selected {',
          '\treturn s.selectFrom(s.GetProxies(touch))\n}\n\n'
          'func (s *Selector) selectFrom(proxies []C.Proxy) C.Proxy {\n'
          '\tselected := s.selected.Load()\n\tfor _, proxy := range proxies {\n'
          '\t\tif proxy.Name() == selected {')

    patch(fallback, 'selected       string', 'selected       atomic.TypedValue[string]')
    patch(fallback, '"fixed":          f.selected,', '"fixed":          f.selected.Load(),')
    patch(fallback, '\tf.selected = name\n\tif !p.AliveForTestUrl',
          '\tf.selected.Store(name)\n\tif !p.AliveForTestUrl')
    patch(fallback, '\tf.selected = name\n}', '\tf.selected.Store(name)\n}')
    patch(fallback, '\tproxies := f.GetProxies(touch)\n\tfor _, proxy := range proxies {\n'
          '\t\tif len(f.selected) == 0 {',
          '\treturn f.findAliveFrom(f.GetProxies(touch), true)\n}\n\n'
          'func (f *Fallback) findAliveFrom(proxies []C.Proxy, persist bool) C.Proxy {\n'
          '\tselected := f.selected.Load()\n\tfor _, proxy := range proxies {\n'
          '\t\tif selected == "" {')
    patch(fallback, 'proxy.Name() == f.selected {', 'proxy.Name() == selected {')
    patch(fallback, '\t\t\t\t\tf.selected = ""',
          '\t\t\t\t\tif persist {\n\t\t\t\t\t\tf.selected.CompareAndSwap(selected, "")\n\t\t\t\t\t}\n'
          '\t\t\t\t\tselected = ""')

    patch(urltest, 'selected       string', 'selected       atomic.TypedValue[string]')
    patch(urltest, 'fastNode       C.Proxy', 'fastNode       atomic.TypedValue[C.Proxy]')
    patch(urltest, '\tu.selected = name', '\tu.selected.Store(name)')
    patch(urltest, '"fixed":          u.selected,', '"fixed":          u.selected.Load(),')
    # Share the pinned core's URLTest selection and tolerance logic. Only
    # the normal singleflight path publishes the chosen node.
    source = (core / urltest).read_text(encoding='utf-8')
    start = '\t\tproxies := u.GetProxies(touch)\n'
    end = '\t\treturn u.fastNode, nil'
    body = source[source.index(start) + len(start):source.index(end)]
    patch(urltest, start + body + end,
          '\t\tchosen := u.fastFrom(u.GetProxies(touch))\n'
          '\t\tu.fastNode.Store(chosen)\n\t\treturn chosen, nil')
    body = replace_checked(body, 'u.fastNode = proxy\n\t\t\t\t\treturn proxy, nil', 'return proxy')
    body = re.sub(r'\bu\.(selected|fastNode)\b', r'\1', body)
    anchor = 'func (u *URLTest) fast(touch bool) C.Proxy {'
    patch(urltest, anchor,
          'func (u *URLTest) fastFrom(proxies []C.Proxy) C.Proxy {\n'
          '\tselected, fastNode := u.selected.Load(), u.fastNode.Load()\n'
          + textwrap.indent(textwrap.dedent(body), '\t') + '\treturn fastNode\n}\n\n' + anchor)

    balance = groups + 'loadbalance.go'
    strategy_args = 'proxies []C.Proxy, metadata *C.Metadata, touch bool'
    patch(balance, f'type strategyFn = func({strategy_args})',
          f'type strategyFn = func({strategy_args}, probe ...readOnlySelection)')
    for mode, first_line in (
        ('_', 'idxMutex.Lock()'),
        ('_', 'key := utils.MapHash(keyOf(metadata))\n\t\tbuckets :='),
        ('probe', 'key := utils.MapHash(keyOf(metadata))\n\t\tlength :='),
    ):
        anchor = f'return func({strategy_args}) C.Proxy {{\n\t\t{first_line}'
        patch(balance, anchor, anchor.replace('touch bool)', f'touch bool, {mode} ...readOnlySelection)'))
    patch(balance, 'idx, has := lruCache.Get(key)',
          'readOnly := len(probe) != 0\n'
          '\t\tvar idx int\n\t\tvar has bool\n\t\tif readOnly {\n\t\t\tidx, has = lruCache.Peek(key)\n\t\t} else {\n'
          '\t\t\tidx, has = lruCache.Get(key)\n\t\t}')
    patch(balance, 'if !has || nowIdx != idx {', 'if !readOnly && (!has || nowIdx != idx) {')
    patch(balance, '\t\tlruCache.Set(key, 0)', '\t\tif !readOnly {\n\t\t\tlruCache.Set(key, 0)\n\t\t}')
    reject = 'adapter/outbound/reject.go'
    patch(reject, 'import (', 'import (\n\t"cfa/native/proxyip"')
    for signature in (
        'func (r *Reject) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {',
        'func (r *Reject) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {',
    ):
        patch(reject, signature, signature + '\n'
              '\tif proxyip.ReadOnly(ctx) && (r.Type() == C.Reject || r.Type() == C.RejectDrop) {\n'
              '\t\treturn nil, proxyip.ErrBlocked\n\t}')

    tunnel = 'tunnel/tunnel.go'
    patch(tunnel, '\tconfigMux     sync.RWMutex', '\tconfigMux     sync.RWMutex\n'
          '\tproxyIPRuntime context.Context\n\tstopProxyIP context.CancelFunc')
    patch(tunnel, 'func OnSuspend() {\n\tstatus.Store(Suspend)\n}',
          '''func OnSuspend() {
	configMux.Lock()
	defer configMux.Unlock()
	status.Store(Suspend)
	if stopProxyIP != nil {
		stopProxyIP()
		proxyIPRuntime, stopProxyIP = nil, nil
	}
}''')
    patch(tunnel, 'func OnRunning() {\n\tstatus.Store(Running)\n}',
          '''func OnRunning() {
	configMux.Lock()
	defer configMux.Unlock()
	if stopProxyIP != nil {
		stopProxyIP()
	}
	proxyIPRuntime, stopProxyIP = context.WithCancel(context.Background())
	status.Store(Running)
}

// ProxyIPProbeTarget captures the target and the lifetime of its running config.
func ProxyIPProbeTarget(name string) (C.Proxy, context.Context) {
	configMux.RLock()
	defer configMux.RUnlock()
	return proxies[name], proxyIPRuntime
}''')
    patch('hub/executor/executor.go', 'func Shutdown() {', 'func Shutdown() {\n\ttunnel.OnSuspend()')


def patch_dns_events(patch):
    event = 'cfa/native/dnsevents'
    relay = 'component/resolver/relay.go'
    server = 'dns/server.go'
    service = 'dns/service.go'
    resolver = 'dns/resolver.go'
    util = 'dns/util.go'
    dialer = 'tunnel/dns_dialer.go'
    for path in (relay, server, service, resolver, dialer):
        patch(path, 'import (', f'import (\n\t"{event}"')

    # A DNS stream can outlive an observation session. Prepare its owner per message.
    prepare = 'prepareOwner func(context.Context) context.Context'
    tcp = 'func RelayDnsConn(ctx context.Context, conn net.Conn, readTimeout time.Duration)'
    patch(relay, tcp + ' error {',
          tcp + ' error {\n\treturn RelayDnsConnWithOwner(ctx, conn, readTimeout, nil)\n}\n\n'
          f'func RelayDnsConnWithOwner(ctx context.Context, conn net.Conn, readTimeout time.Duration, {prepare}) error {{')
    patch(relay, 'relayDnsPacket(ctx, inData, outBuff, 0)', 'relayDnsPacket(ctx, inData, outBuff, 0, prepareOwner)')
    patch(relay, 'func relayDnsPacket(ctx context.Context, payload []byte, target []byte, maxSize int)',
          f'func relayDnsPacket(ctx context.Context, payload []byte, target []byte, maxSize int, {prepare})')
    udp = 'func RelayDnsPacket(ctx context.Context, payload []byte, target []byte)'
    patch(relay, udp + ' ([]byte, error) {',
          udp + ' ([]byte, error) {\n\treturn RelayDnsPacketWithOwner(ctx, payload, target, nil)\n}\n\n'
          f'func RelayDnsPacketWithOwner(ctx context.Context, payload []byte, target []byte, {prepare}) ([]byte, error) {{')
    patch(relay, 'relayDnsPacket(ctx, payload, target, SafeDnsPacketSize)',
          'relayDnsPacket(ctx, payload, target, SafeDnsPacketSize, prepareOwner)')
    patch(relay, '\tr, err := ServeMsg(ctx, msg)',
          '\tif dnsevents.Enabled() {\n'
          '\t\tif prepareOwner != nil {\n\t\t\tctx = prepareOwner(ctx)\n\t\t}\n'
          '\t}\n'
          '\tctx, observation := dnsevents.Start(ctx, msg)\n\tr, err := ServeMsg(ctx, msg)')
    patch(relay, '\t\treturn m.PackBuffer(target)',
          '\t\tdata, packErr := m.PackBuffer(target)\n'
          '\t\tif packErr != nil {\n\t\t\tm = nil\n\t\t}\n'
          '\t\tobservation.Finish(msg, m, err)\n'
          '\t\treturn data, packErr')
    patch(relay, '\tdata, err := r.PackBuffer(target)\n\tif err != nil {',
          '\tdata, err := r.PackBuffer(target)\n\tif err != nil {\n\t\tobservation.Finish(msg, nil, err)')
    patch(relay, '\treturn data, nil\n}',
          '\tobservation.Finish(msg, r, nil)\n\treturn data, nil\n}')
    patch(server, '\tmsg, err := s.service.ServeMsg(context.Background(), r)',
          '\tctx, observation := dnsevents.Start(context.Background(), r)\n'
          '\tmsg, err := s.service.ServeMsg(ctx, r)')
    patch(server, '\t\tw.WriteMsg(m)', '\t\tobservation.Finish(r, m, err)\n\t\tw.WriteMsg(m)')
    patch(server, '\tmsg.Compress = true\n\tw.WriteMsg(msg)',
          '\tmsg.Compress = true\n\tobservation.Finish(r, msg, nil)\n\tw.WriteMsg(msg)')
    patch(service, '\tr, err := s.handler(icontext.NewDNSContext(ctx), msg)',
          '\tdnsCtx := icontext.NewDNSContext(ctx)\n\tr, err := s.handler(dnsCtx, msg)\n'
          '\tif dnsevents.Enabled() && err == nil {\n'
          '\t\tswitch dnsCtx.Type() {\n'
          '\t\tcase icontext.DNSTypeHost: dnsevents.SourceIfUnknown(ctx, "hosts")\n'
          '\t\tcase icontext.DNSTypeFakeIP: dnsevents.SourceIfUnknown(ctx, "fake-ip")\n'
          '\t\t}\n\t}')

    middleware = 'dns/middleware.go'
    patch(middleware, 'import (', f'import (\n\t"{event}"')
    patch(middleware, '\t\tcase D.TypeSVCB, D.TypeHTTPS:\n\t\t\t\treturn handleMsgWithEmptyAnswer(r), nil',
          '\t\tcase D.TypeSVCB, D.TypeHTTPS:\n'
          '\t\t\t\tdnsevents.SourceIfUnknown(ctx, "fake-ip")\n\t\t\t\treturn handleMsgWithEmptyAnswer(r), nil')
    for pool in ('fakePool', 'fakePool6'):
        patch(middleware, f'if {pool} == nil {{\n\t\t\t\t\treturn handleMsgWithEmptyAnswer(r), nil',
              f'if {pool} == nil {{\n\t\t\t\t\tdnsevents.SourceIfUnknown(ctx, "fake-ip")\n'
              '\t\t\t\t\treturn handleMsgWithEmptyAnswer(r), nil')
    patch(middleware, 'if !ipv6 && q.Qtype == D.TypeAAAA {\n\t\t\treturn handleMsgWithEmptyAnswer(r), nil',
          'if !ipv6 && q.Qtype == D.TypeAAAA {\n\t\t\tdnsevents.SourceIfUnknown(ctx, "local")\n'
          '\t\t\treturn handleMsgWithEmptyAnswer(r), nil')

    # Keep origin with the selected answer. The embedded message lets
    # upstream retry, IP filtering and response checks stay unchanged.
    patch(resolver, 'type result struct {\n\tMsg   *D.Msg', 'type result struct {\n\tdnsResult')
    patch(resolver, 'singleflight.Group[*D.Msg]', 'singleflight.Group[dnsResult]')
    patch(resolver, '\tif hit {\n\t\tlog.Debugln("[DNS] cache hit',
          '\tif hit {\n\t\tdnsevents.SetOrigin(ctx, dnsevents.Origin{Source: "cache"})\n'
          '\t\tlog.Debugln("[DNS] cache hit')
    patch(resolver, 'fn := func() (result *D.Msg, err error) {',
          'fn := func() (result dnsResult, err error) {')
    patch(resolver, 'result = &D.Msg{}', 'result = dnsResult{Msg: &D.Msg{}}')
    patch(resolver, 'putMsgToCache(r.cache, q, result)', 'putMsgToCache(r.cache, q, result.Msg)')
    patch(resolver, 'singleflight.Result[*D.Msg]', 'singleflight.Result[dnsResult]')
    patch(resolver, '\t\tmsg = ret\n\t\tif shared {',
          '\t\tmsg = ret.Msg\n\t\tif ret.origin != nil { dnsevents.SetOrigin(ctx, *ret.origin) }\n\t\tif shared {')
    patch(resolver, 'ipExchange(ctx context.Context, m *D.Msg) (msg *D.Msg, err error)',
          'ipExchange(ctx context.Context, m *D.Msg) (msg dnsResult, err error)')
    patch(resolver, 'res.Msg, res.Error', 'res.dnsResult, res.Error', count=5)
    patch(resolver, '&result{Msg: res, Error: err}', '&result{dnsResult: res, Error: err}')
    for clients, msg in (('matched', 'm'), ('r.main', 'm'), ('client', 'msg')):
        patch(resolver, f'batchExchange(ctx, {clients}, {msg})',
              f'batchExchangeWithOrigin(ctx, {clients}, {msg}, true)')

    patch(util, 'func batchExchange(ctx context.Context, clients []dnsClient, m *D.Msg) (msg *D.Msg,',
          'func batchExchangeWithOrigin(ctx context.Context, clients []dnsClient, m *D.Msg, observe bool) (msg dnsResult,')
    patch(util, 'picker.WithTimeout[*D.Msg]', 'picker.WithTimeout[dnsResult]')
    patch(util, 'fast.Go(func() (*D.Msg, error) {', 'fast.Go(func() (dnsResult, error) {')
    patch(util, 'client.ExchangeContext(ctx, m)', 'exchangeDNS(ctx, client, m, observe)', count=2)
    patch(util, 'return nil, err\n\t\t\t} else if cache', 'return dnsResult{}, err\n\t\t\t} else if cache')
    patch(util, 'return nil, errors.New("server failure: "', 'return dnsResult{}, errors.New("server failure: "')
    patch(util, 'msgToLogString(m), client.Address()', 'msgToLogString(m.Msg), client.Address()')
    patch(util, 'msg = fast.Wait()\n\tif msg == nil', 'msg = fast.Wait()\n\tif msg.Msg == nil')

    patch(dialer, '\t\t\treturn dialer.DialContext(ctx, network, addr, opts...)',
          '\t\t\tdnsevents.SetEgress(ctx, "direct", "")\n\t\t\treturn dialer.DialContext(ctx, network, addr, opts...)')
    patch(dialer, '\t\t\treturn dialer.DialContext(ctx, network, metadata.AddrPort().String(), opts...)',
          '\t\t\tdnsevents.SetEgress(ctx, "direct", "")\n'
          '\t\t\treturn dialer.DialContext(ctx, network, metadata.AddrPort().String(), opts...)')
    patch(dialer, '\t\tlogMetadata(metadata, rule, conn)',
          '\t\trecordDNSEgress(ctx, proxyAdapter, conn)\n\t\tlogMetadata(metadata, rule, conn)')
    patch(dialer, '\t\tlogMetadata(metadata, rule, packetConn)',
          '\t\trecordDNSEgress(ctx, proxyAdapter, packetConn)\n\t\tlogMetadata(metadata, rule, packetConn)')

    tun = 'listener/sing_tun/dns.go'
    patch(tun, 'import (', 'import (\n\t"cfa/native/dnsevents/owner"')
    patch(tun, 'return resolver.RelayDnsConn(ctx, conn, resolver.DefaultDnsReadTimeout)',
          'return resolver.RelayDnsConnWithOwner(ctx, conn, resolver.DefaultDnsReadTimeout,\n'
          '\t\t\towner.PrepareTCPUID(metadata.Source.AddrPort(), metadata.Destination.AddrPort()))')
    patch(tun, 'go relayDnsPacket(ctx, buffer, rwOptions, metadata.Destination, nil, &writer)',
          'go relayDnsPacket(ctx, buffer, rwOptions, metadata.Source, metadata.Destination, nil, &writer)')
    patch(tun, 'go relayDnsPacket(ctx, readBuff, rwOptions, dest, &mutex, &writer)',
          'go relayDnsPacket(ctx, readBuff, rwOptions, metadata.Source, dest, &mutex, &writer)')
    patch(tun, 'rwOptions network.ReadWaitOptions, dest M.Socksaddr, mutex *sync.Mutex',
          'rwOptions network.ReadWaitOptions, source, dest M.Socksaddr, mutex *sync.Mutex')
    patch(tun, 'resolver.RelayDnsPacket(ctx, inData, writeBuff.FreeBytes())',
          'resolver.RelayDnsPacketWithOwner(ctx, inData, writeBuff.FreeBytes(), func(ctx context.Context) context.Context {\n'
          '\t\treturn owner.ForUDP(ctx, source.AddrPort(), dest.AddrPort())\n\t})')

    outbound = 'adapter/outbound/dns.go'
    patch(outbound, 'import (', 'import (\n\t"cfa/native/dnsevents/owner"')
    patch(outbound, 'go resolver.RelayDnsConn(context.Background(), right, 0)',
          'go resolver.RelayDnsConnWithOwner(context.Background(), right, 0, owner.PrepareMetadata(metadata))')
    patch(outbound, '\t\tctx:      ctx,\n', '\t\tctx:      ctx,\n\t\tprepareOwner: owner.PrepareMetadata(metadata),\n')
    patch(outbound, 'response chan dnsPacket', 'response chan dnsPacket\n\tprepareOwner func(context.Context) context.Context')
    patch(outbound, 'resolver.RelayDnsPacket(ctx, buf[:len(p)], buf)',
          'resolver.RelayDnsPacketWithOwner(ctx, buf[:len(p)], buf, d.prepareOwner)')
