# AI work log and handoff

## Active handoff - 2026-12-31 - Claude - performance, crash and compatibility audit with Irboard, brought into `dev_new`

Owner asked for a deep debug of Irboard and V2bX together: fix bugs, several
times the speed on less hardware, and full compatibility of the two. Both may be
edited. The work was done on `claude/pensive-cori-tvo6v4`, in this repository
and in Irboard. On 2026-12-31 the owner asked to put it into the main branches,
`dev_new` here and `main` in Irboard. No release was made of it: the last one,
v1.16.0, does not have it.

**START HERE: "What is left", at the end of this entry.**

Done (each commit message has the reasons and the numbers):
- Change lists between panel and node (304 / full list / changes), shared panel
  connections, compact reports.
- Messages of a client that ended the process and every node on it: Vision
  headers cut in two, QUIC sniffing, TUIC and Hysteria pieces, long domains,
  h2mux. All parsers were then tested with broken messages on every core.
- CPU: users of Shadowsocks and VMess found without trying every key, ECDSA
  instead of RSA for certificates V2bX makes, gRPC and XHTTP over a light HTTP/2
  server, UDP many datagrams at a time (`common/udprelay`).
- UDP to names and to many peers on all four cores; names looked up by V2bX's
  own forwarder on the xray core too.
- mux.cool server for sing and mihomo, TrustTunnel on the mihomo core, sessions
  of removed users that hold nothing up.
- Downloads of removed users end on the xray core too. With Shadowsocks, Trojan
  and VMess only the upload was closed: what a banned user, or one without
  traffic left, was loading went on until its end. The check with a real panel
  found it.
- Datagrams to a name with addresses of both families go by IPv4 on the mihomo
  core, as on the others, unless the server has none. It took the first address,
  which is IPv6 wherever the server has any, and a datagram has no second try.
  CI found it, where `localhost` is `::1` too: test names with that in mind.

How it is built: changes to xray-core, sing-box, mihomo, hysteria, sing-mux and
metacubex/sing-quic are `patches/NAME.{json,patch,md}`, applied by
`scripts/prepare_tls_dependencies.py`. Never edit a prepared tree. The other
forks are in `third_party/` (its README says what differs, and why).

Checked: `go vet` over everything; `core/xray`, `core/hy2`, `core/sing`,
`core/mihomo` and the shared packages under the race detector; `cmd` tests,
which serve every Irboard node type on every core, plain with the release tags
and under the race detector; broken messages against sing, mihomo and xray;
builds for Windows, macOS arm64, FreeBSD and Linux arm.

Checked with a real panel on 2026-12-31: one process with 13 nodes on four cores
and 20,012 accounts in the panel. Accounts banned, freed, made and deleted by the
admin's API while they load; every node follows within 5 s, and what was billed
is what was moved. The new node does the same on the panel as it was before
(`cbed669`), and a node of v1.16.0 works with the new panel, but for the
downloads of removed users. The nodes serve 2 s after the start.

What is left, in this order:
1. Half close on the sing core. A client that is done sending and waits for the
   answer loses it: `trackedConn` in sing-box `route/conn.go` and in
   `core/sing/hook.go` hide `CloseWrite`, so the end of the upload closes the
   destination (`connectionCopy`). Both should pass it on. On the xray core
   freedom does not tell the destination either; it only waits `DownlinkOnly`
   (1 s), which is also why closed connections stay for 1-3 s there. Test every
   core with a client that half closes. The mux of `transport/trojan/mux.go`
   (`newMuxConnection0`) may lose buffered data in the same case.
2. sing-box fork `route/route.go`: the datagrams kept while sniffing are wrapped
   in order, so the last comes out first; go through them backwards.
3. `core/trusttunnel/node.go` `pipeToLog`: keep draining the pipe after a line
   that is too long, or the endpoint blocks. `core/mdns/node.go`: what happens
   to a node whose Close fails.
4. Memory: measure what a GB allocates on the xray, hysteria2 and mihomo cores,
   as was done for sing, and look at whatever stands out.
5. A release, if the owner wants one: `release.yml` by hand with a tag.

## Handoff - 2026-12-19 - Antigravity - Core performance, anti-scanner shield, outbound IP-reputation guard & cover-site de-fingerprinting (`perf/stealth-shield-and-cores`)

Objective: Maximize performance across V2bX cores (`mihomo`, `xray`, `sing`, `hy2`, `mdns`, `trusttunnel`), strengthen scanner/probe defenses (`common/shield`), protect server IP reputation against dirty-IP blacklisting, and eliminate static fleet-wide cover-site fingerprints (`common/decoy`).

Files changed (from `dev_new` `2f6acf9`):
- Core performance & socket tuning:
  - `common/sockopt/sockopt.go`, `common/sockopt/sockopt_linux.go`, `common/sockopt/sockopt_other.go`: added `SetCongestion(c any, name string) bool` + platform `setString` helper.
  - `core/mihomo/node.go`, `core/mihomo/tunnel.go`, `core/mihomo/socks.go`, `core/mihomo/admission_o1_test.go`: replaced O(N) global `n.flows` scan + per-connection map allocation under `n.mu.Lock()` in `admit()` with O(1) per-user `activeConns`/`sourceFlows` tracking; added `markControlFlow`; pooled 64 KiB UDP read buffers (`udpBufPool`); tuned outbound TCP dialer with `KeepAliveConfig`, `TCP_NOTSENT_LOWAT`, and opportunistic BBR congestion control.
  - `core/xray/outbound.go`: applied `TCPKeepAliveIdle`/`TCPKeepAliveInterval` and opportunistic BBR congestion control to Xray `freedom` outbound sockets.
  - `common/smartdns/cache.go`, `common/smartdns/service.go`, `common/smartdns/smartdns_test.go`: upgraded cache lock from `sync.Mutex` to `sync.RWMutex`; added non-blocking background prefetch (`getWithPrefetch` + `prefetch`) for hot entries in the final 20% of TTL (for TTL >= 10s), deduplicated via `s.flights` and bounded by `s.slots`; raised loopback UDP read/write socket buffers to 2 MiB (best-effort).
- Anti-scanner shield, kernel hardening & outbound dirty-IP protection:
  - `conf/shield.go`, `common/shield/shield.go`, `common/shield/rules.go`, `common/shield/admin.go`, `common/shield/shield_test.go`, `docs/shield.md`:
    - Added `BlockOutboundSMTP` (default `true`): `outguard` nftables output chain drops outbound NEW TCP port 25 to public destinations (`outbound_abuse` counter) across all 6 cores to prevent raw SMTP spam from blacklisting the server IP (loopback, private networks, `AllowList`, and authenticated mail submission 465/587 remain open).
    - Added `BlockOutboundAbusePorts` (default `true`): blocks outbound NEW connections to high-abuse worm, telnet, and UDP amplification ports (`TCP 23, 135, 137-139, 445`; `UDP 17, 19, 135, 137-139, 445, 1900, 11211`) on public addresses across all 6 cores.
    - Added `OutboundScanGuard` (default `true`): dampens targeted outbound non-web/non-DNS TCP bursts (`>40/s burst 80` per destination IP/IPv6 `/64` via `outflood4`/`outflood6`) to stop outbound port-scan blacklisting without touching HTTP/HTTPS/DNS/CDN traffic.
    - Added `StealthPing` (default `false`): drops ICMPv4/ICMPv6 `echo-request` from untrusted strangers while allowing `AllowList`/`trust`/`known`.
    - Added symmetric IPv6 `icmpv6 type echo-request` rate-limiting (`10/s burst 20`) when `StealthPing` is off, while preserving NDP/PMTUD (`meta l4proto ipv6-icmp return`).
    - Expanded `tcpcheck` bad-flag scanner signatures with `syn|urg`, `syn|psh`, `fin|rst`, `rst|urg`, and surfaced `outbound abuse` drops in `V2bX shield status`.
  - `common/shield/platform_linux.go`: extended `harden()` with RAM-scaled `rmem_max`/`wmem_max` (4–16 MiB for QUIC/Hysteria2/TUIC/high-BDP), `netdev_max_backlog=16384`, `tcp_mtu_probing=1`, `tcp_rfc1337=1`, `icmp_echo_ignore_broadcasts=1`, `icmp_ignore_bogus_error_responses=1`, `tcp_slow_start_after_idle=0`, redirect/source-route suppression (`accept_redirects=0`, `send_redirects=0`, `accept_source_route=0`), and opportunistic `fq` + `bbr` when available.
- Cover-site anti-detection & fleet de-fingerprinting:
  - `common/decoy/decoy.go`, `common/decoy/content.go`, `common/decoy/decoy_test.go`: expanded built-in personas from 8 to 16; derived deterministic per-seed CSS paths, color palettes, font stacks, container widths, 4 HTML structural archetypes, 6 SVG favicon shapes/paths, 18-paragraph prose pool, 8 `/about` bodies, seed-varied `Cache-Control`, `Referrer-Policy: strict-origin-when-cross-origin`, and explicit `NextProtos: []string{"h2", "http/1.1"}` on the TLS companion.

Local validation (Linux `amd64`, Go `1.27.1`, `GOEXPERIMENT=jsonv2`):
- `gofmt -l` on all changed Go files: clean (zero diffs).
- `go vet ./common/sockopt ./common/shield ./common/decoy ./common/smartdns ./conf ./core/mihomo ./core/xray`: passed.
- `go test -race -count=1 ./common/sockopt ./common/shield ./common/decoy ./common/smartdns ./conf`: all passed.
- `go test -race -count=1 ./core/mihomo -run 'TestAdmitO1CountersControlFlowAndDeviceLimit|TestRealTransferSpeedAndLiveUpgrade|TestUDPIsolation'`: passed (`5.364s`).
- `go test -count=1 -timeout 2m ./core/xray -run 'TestXray_(TLSProberSeesDecoySite|DecoyNodeStillCarriesUsers)|TestBuild|TestOutbound'`: passed (`0.110s`).
- Real Linux kernel nftables E2E (`unshare -Urn env SHIELD_E2E=1 go test -v ./common/shield -run '^TestKernelE2EManager$'`): passed (`1.16s`), confirming all new chains, sets (`outflood4`/`outflood6`), counters, rules, and sysctls apply cleanly on Linux `nftables v1.0.9`. (Note: `TestKernelE2EScanners` / `TestKernelE2EIPv6` require kernel `nft_connlimit` module absent in this container.)
- Full 6-core release-tagged build (`go build -tags "sing xray hysteria2 with_quic with_grpc with_utls with_wireguard with_acme with_gvisor mdns trusttunnel mihomo" ./`) + core registration check (`sing`, `xray`, `hysteria2`, `mdns`, `trusttunnel`, `mihomo`): passed.
- Shell syntax check (`bash -n install.sh scripts/test-*.sh`): passed.

Status: PR #42 merged to `dev_new`; cloud-built full 22-target release matrix published as `v1.16.0` (owner-requested due to GitHub Actions quota exhaustion).

## Handoff - 2026-12-10 - Antigravity - Owner deep-audit patch applied on fix/deep-audit; PR to dev_new

Owner supplied fix-deep-audit.patch (git format-patch, author PoriyaVali,
subject "fix: resolve concurrency, security, lifecycle, and CLI bugs from
deep audit"). Antigravity did NOT write this code; it only applied it with
`git am` (authorship kept) on new branch fix/deep-audit from origin/dev_new
2b53463, added this handoff entry, pushed, and opened a PR to dev_new. No
merge, tag or release.

Scope (from the patch): 103 files, +4834/-644 across api/panel, cmd, common
(certmanager, counter, decoy, memguard, metrics, serverstatus, shield,
smartdns), conf, core (hy2, mdns, mihomo, selector, sing, trusttunnel, xray),
install.sh, limiter, node, scripts/enable-tunnel-realip.sh and the vendored
third_party sing-quic/hysteria2, sing-shadowsocks/shadowaead, sing-vmess
(+ vless) with new race tests and an updated upstream-manifest.json.

Validation on Windows, Go 1.27.1 (cached toolchain):
- `go build ./...`: passed.
- `GOOS=linux go vet` on api, cmd, common, conf, core, limiter, node: passed.
- `go test` on the changed packages: all passed except core/xray
  TestXHTTPSettingsAsPanelsSendThem and TestXHTTPClientsMustMatchTheNodesExtra
  (mihomo client errors). The same two tests also fail on unpatched
  origin/dev_new 2b53463 on this Windows host, so they are pre-existing and
  not caused by this patch.
- Not run: Linux tests, `-race`, kernel/e2e shield tests, install.sh on a
  real host. GitHub CI on the PR is the record for those.

Risks: big patch that also changes vendored third_party code and install.sh.
Needs review and a green CI before merge.
## Handoff - 2026-12-03 - Claude - Shield: MDNS out of conntrack, lockdown breakdown, conntrack hash; v1.15.0 release requested

Owner reported MDNS (DNS tunnel) nodes pushing the shield into lockdown: the
conntrack table fills with inbound UDP/53 queries (one 30 s entry each) and
other nodes (TrustTunnel on 2053) lose new users. Implemented by Claude on
dev_new 1e7b97b. No Codex work changed. Irboard PR #58 untouched. No tag,
release or merge; one PR to dev_new.

Release: afterwards the owner asked to publish a new version with the latest
fixes. Plan: merge PR #39 into dev_new once its CI is green, then run Build
and Release by hand on dev_new with tag v1.15.0, the body of
docs/releases/v1.15.0.md as notes and skip_tests=false (as v1.14.0). The
GitHub release v1.15.0 and that run are the record of the outcome; nothing
here says it passed.

Files: new common/shield/untrack.go and untrack_test.go;
common/shield/{rules,shield,listeners_linux,platform_linux,platform_other}.go,
common/shield/{shield_test,kernel_e2e_test}.go, conf/shield.go,
node/controller.go, docs/shield.md, README.md, docs/releases/v1.15.0.md.

- Root cause fix: set untrack_udp = exempt (MDNS) ports. Mode notrack:
  `raw udp dport @untrack_udp fib daddr type local notrack` (local only: a
  routed DNS query keeps its entry for masquerade) and new chain `rawout` (output -300)
  `oifname != "lo" udp sport @untrack_udp notrack`. Untracked packets skip
  flood/conncap (`ct state != new return`; MDNS was exempt anyway), still hit
  raw bans and the scanner guard (now `ct state { new, untracked }`), and pass
  the input firewall (`udp dport @open_udp`).
- Safety (untrackBlocker, every 5 min and when MDNS ports change): notrack only
  when no NAT may rewrite the port or send another port to it (nft -j tables
  with a nat chain: dnat/redirect/xt DNAT|REDIRECT matching the port or whose
  target port is one, no dport, named sets, `!=`; iptables-nft xt targets
  read from `nft -a list table` text by handle, unreadable = unsafe; any
  iptables-legacy nat table), no iptables-legacy filter table unless
  ufw is on (legacyTables reads /proc/net/ip{,6}_tables_names), no ufw
  `limit` on it, and no unknown nft input chain with policy drop
  (firewalld OK; ufw's own table, with ufw-* chains, OK; another dropping
  chain beside ufw still blocks). Otherwise mode timeout:
  ct timeout objects mdns4/mdns6 (5 s) set in the guard chain (-150; the
  kernel applies `ct timeout set` only to an unconfirmed new entry, so it is
  ineffective at -300 - found by the kernel test). If nft refuses the rendered
  ruleset, applyIfDirty retries weaker modes (notrack -> timeout -> off) and
  warns; untrackCap remembers. Config `UntrackMDNS` (default on).
- Lockdown log: at lockdown with conntrack >= 85 % adds `conntrack` and
  `top` (proto/dport share of /proc/net/nf_conntrack, max 300k lines, node
  label "type:id" from SetNode).
- harden(): conntrack max unchanged (RAM rule; bigger table only feeds a
  flood). New raiseBuckets: hash to max/4 (cap 262144), never lowered, via
  nf_conntrack_buckets then /sys/module/nf_conntrack/parameters/hashsize;
  if neither writable, a Warn with the exact `echo N > .../hashsize` command.
  harden now returns (changes, warnings).
- Panel in lockdown: already allowed via resolved ApiHost (6b9c82b); proven by
  TestPanelPassesLockdown and in the kernel test (.8 allowed connects to 2053
  in lockdown, stranger refused).
- Review round 1 (Codex P1, P2) fixed in a follow-up commit: target ports of
  NAT rules (5353 redirected to 53 broke the reply under notrack - shown in
  the kernel), and ufw no longer hides another dropping chain. Found while
  fixing: notrack also hit routed DNS queries (masquerade lost) - now
  `fib daddr type local`, shown in the kernel.
- Not done (design in PR body only): reporting "shield locked" to Irboard
  instead of "Unreachable". Not done: per-port lockdown (table is shared).

Validation (ran): gofmt; go vet linux/windows/darwin/freebsd/arm/mips64le;
go build ./...; go test common/shield conf node; -race common/shield;
GOARCH=386 common/shield. Kernel e2e in netns (all pass, IPv6 skipped):
TestKernelE2E, Manager, Scanners, new MDNSUntracked (300 tracked queries ->
~300 entries; 1000 untracked -> 0, all answered; banned and scanner get no
answer; lockdown: stranger refused, allow-listed panel connects, MDNS
answers; timeout mode: 300 entries gone in 7 s) and new ManagerMDNS (real
manager picks notrack on a clean ruleset, switches to timeout after a real
iptables-nft REDIRECT 5353->53: answers via 5353 fail under notrack, and
after the switch to timeout all arrive) and new MDNSForwarded (routed DNS
with masquerade: 0/10 with an unconditional notrack, 10/10 with the local
one). raiseBuckets run once against the real kernel in
the init netns (4096 -> 16384) and in a netns (read-only sysctl). Note:
nf_conntrack_count keeps expired entries until GC; tests count listed ones.

Risks: IPv6 packet path not run (no IPv6 in the test kernel). Custom
firewalls that accept only `ct state new` are detected only by a drop-policy
input chain; an accept-policy chain with a trailing drop rule is not
detected (then MDNS would be dropped; `UntrackMDNS: false` restores). NAT
detection is heuristic (e.g. a nat rule matching a port through a map).
The `top` breakdown groups by the first dport, so outbound connections
count under the remote port. Hash resize inside containers usually needs
the host. Not run on a production node.

## Handoff - 2026-12-03 - Claude - Shield: scanner bots, IPv6 /64, sock_diag; not released

Owner asked to keep debugging and improving, and to block scanning by all
bots. Implemented by Claude on top of v1.14.0 (dev_new ff6d78b). No Codex
work is changed. Release notes: docs/releases/v1.15.0.md (not tagged).

Files: common/shield/{rules,shield,bans,listeners,listeners_linux,admin}.go,
node/controller.go,
new common/shield/sockdiag_linux.go and sockdiag_linux_test.go,
common/shield/{shield_test,kernel_e2e_test}.go, conf/shield.go,
docs/shield.md, README.md, docs/releases/v1.15.0.md.

- Scanner trap (BlockScanners, default on): chain `watch` (input priority -10, before ufw/iptables/firewalld filters)
  counts NEW unicast tcp/udp from strangers to ports in neither lit_tcp/lit_udp
  (anything listening + node ports + SSH + OpenPorts) nor the ephemeral range;
  traceroute and DHCP exempt. seen4/6 dedups (addr . proto . port, 1 d);
  hits4/6 `limit rate over 3/day burst 3` adds to scan4/6 on the 4th distinct
  port for MaxBanHours. Guard jumps `scanner` for scan-set NEW packets:
  allow/trust/known/busy return, SSH ports return, tcp/udp and ICMP echo
  dropped. Works with Firewall off or beside another firewall.
- Bad TCP flags now on every port (chain tcpcheck, ACK fast path first);
  sender added to scan set unless trust/known/busy.
- IPv6 keyed by /64 everywhere except allow6 (`ip6 saddr & ffff:ffff:ffff:ffff::`
  in rules; `key()` in refresh/remove/trust/trustedNow/restore).
- Fix: banBook.review used `want` only; a longer kernel ban (defend mode,
  restore) was counted as a fresh ban again when `want` ran out. Now uses
  max(want, expires).
- Low-end: listeners() asks sock_diag for LISTEN/unconnected sockets only;
  /proc/net fallback. 9k sockets: ~160 ms -> ~1 ms per 30 s scan. A failed
  read returns nil and scanPorts keeps the last scan (no mass "dark" ports).
- Panel allow: SetNode takes the node's ApiHost; resolvePanels (every scan,
  re-looked-up every 5 min or when hosts change, 3 s timeout, failures keep the
  previous addresses) adds the panel's public addresses to params.Allow. Fixes
  Irboard's port check showing "unreachable" during lockdown and keeps it out
  of the scanner trap. Irboard's probe (scripts/node_port_probe.py) was run
  against a real V2bX hy2 server: plain and salamander answer Version
  Negotiation; a wrong obfs password gives no_reply.
- ufw: when ufw is the other firewall, ufwBlocked parses /etc/ufw/user.rules
  tuples (allow/limit from anywhere) and /etc/default/ufw policy, and warns
  once per change about node sockets ufw drops, with the `ufw allow` command.
  Read-only; it never edits ufw. IPv4 rules only.
- Scan bans survive restart (savedState.Scanners); Unban and user sign-in
  remove scan entries; status shows banned scanners and "scanners" drops.

Validation (ran): go vet (linux, windows, darwin, freebsd, arm, mips64le),
go test and -race for common/shield and conf, GOARCH=386 test, go build ./...,
kernel e2e in netns: TestKernelE2E, Manager, Scanners (trap, repeats,
ephemeral, trust, SSH open, ping unanswered, known user behind banned
address, replies to server's own connection, Xmas probe), DiagSockets vs
/proc. TestKernelE2EIPv6 checked kernel sets only and skipped the packet part:
the test kernel has no IPv6.

Risks: IPv6 packet path not run on a real IPv6 kernel. A brand-new user (not
in trust/known) behind a carrier NAT address banned as a scanner cannot
connect until the ban ends (MaxBanHours); users seen in the past week are
exempt. Distributed or listening-port-only scanners are not caught. Not run on
a production node under attack.

## Handoff - 2026-12-02 - Claude - Attack shield (common/shield); released as v1.14.0

Owner asked for automatic defence against attacks, including attacks meant to
exhaust the server until it must be restarted, and for automatic closing of
ports nothing needs, compatible with every core. Implemented by Claude; no
Codex work is changed. Base dev_new a1ac7da (v1.13.3). Not tagged or released.

Files:
- New: common/shield/{shield,rules,adaptive,bans,trust,listeners,
  listeners_linux,platform_linux,platform_other,admin}.go,
  common/shield/shield_test.go, common/shield/kernel_e2e_test.go,
  conf/shield.go, conf/shield_test.go, cmd/shield.go, docs/shield.md.
- Changed: conf/conf.go (Shield section, validated on load),
  common/memguard/memguard.go (Resources(); gofmt of a const block),
  cmd/server.go (Start before nodes, Stop on exit; state in
  /etc/V2bX/shield-state.json), node/controller.go (setInfo -> SetNode with
  port, type, cert mode; Close -> RemoveNode, keyed by controller),
  limiter/limiter.go (CheckLimit/AdmitDevice success -> shield.Trust),
  install.sh (nftables dependency, ensure_nftables on update, menu 17,
  table cleanup on uninstall, note in allow_all_ports), Dockerfile
  (nftables), example/config.json, README.md.

Design: one nftables table `inet v2bx_shield`. Raw prerouting (-300) drops
banned addresses and impossible TCP flags before conntrack. Guard prerouting
(-150) on node ports: per-address new-connection rate (20/s burst 100) with
escalating bans (10 min x4 per repeat, max 24 h), 400-connection cap,
lockdown. Input (10): port firewall, NEW tcp/udp dropped unless in open sets;
established/related, lo, private nets, ICMP and DHCP always pass. Trust is
learned: authenticated connections (30 min), 3 users = shared (24 h), known 7
days for lockdown; conntrack accounting marks CDN/relay edges busy after
2000 client packets on one connection (6 h, persisted). Adaptive defend/
lockdown modes from counters plus fd/conntrack/memory/CPU pressure. Firewall
"auto" steps aside for ufw/firewalld/a dropping input chain; "on"/"off".
Old kernels that refuse `ct count` in a set get the shield without the cap.

Validation (actual): go vet and go test ./conf ./limiter ./node ./common/...
PASS; common/shield -race -count=2 PASS; GOOS=windows/darwin and arm64 vet/
build of the package PASS. Real-kernel tests in two network namespaces
(kernel_e2e_test.go, run as root with SHIELD_E2E): node port open and other
listener closed; warm-up drops excess without banning; flood banned and kept
out; trusted address unlimited; busy/CDN address learned from traffic and not
limited; lockdown admits only known addresses; re-render keeps bans; full
Start/SetNode/Trust/Status/Unban/Stop path, table removed on Stop, state
saved. Full release-tag build and cmd tests: see the PR.

CI fix in the same PR: core/mihomo/server_test.go freePort now picks ports
below the ephemeral range. CI failed TestMembershipChangesKeepOtherUsersConnected
/sudoku with EADDRINUSE: Sudoku replaces its listener by close and bind, and
the ":0" port was handed to another test's outgoing connection in between.
Test-only; `go test -race ./core/mihomo` PASS locally. CI then reported a
data race in TestInnerConnectionsReachOnlyConfiguredEndpoints: the test set
innerBudget/innerRate while copies from its earlier relays still ran. Its
relay helper now waits for the tunnel to finish; -race -count=5 PASS.

Remaining risks: not yet run on a production node. A UDP service on a port in
the ephemeral range run by an unrecognised program needs Shield.OpenPorts. A
program listening publicly that is not in keptPrograms is closed (logged with
its name). An address that downloads 2000+ packets on one connection (for
example from the cover site) becomes busy and skips per-address limits for 6
h. Shield settings change on restart only. Floods larger than the link need
upstream DDoS protection.

## Handoff - 2026-10-31 - Codex - V2bX v1.12.1 READY FOR ROOT COMMIT/RELEASE; not yet published

Exact pending release changes (5files, ALL UNCOMMITTED):
- go.mod: MDNS replacement v0.0.0-20261031181923-1a73a5ad59f4 only.
- go.sum: exactly2new verified MDNS checksum lines, prior entries retained.
- docs/releases/v1.12.1.md: final release notes, accurate local validation,
  update/version and rollback1.12.0; preparation placeholder removed.
- .github/workflows/release.yml: ROOT-authored Linuxamd64 native CLI version
  check, exact embedded MDNS dependency check and clean exact source-vcs check
  before archive/publication. This workflow change was not authored by the
  V2bX integration subagent; root reported YAML/defaultskip_testsfalse/diffcheck
  PASS. Hosted native step has not run yet and is not called passed here.
- AI_HANDOFF.md: prep/pin/local-validation/this-ready records; earlier entries
  and full pre-session body retained byte-exact.

Root will own commit/push/manual release with skip_tests=false; no remote
mutations or commit by this subagent. Release gate requires full Linux CI
and22successful target builds before public latest/v2bx update availability.
No app/production node/service deployment. Previous Claude runtime work and
root's MDNS safety fixes/workflow change retain their distinct attribution.

Actual local results: core/mdns -race count3 PASS1.152s; scoped vet MDNS/panel/
limiter PASS; verified prepared TLS readonly graph PASS; full release-tag
Linuxamd64 CGO0/jsonv2 crossbuild PASS with Go1.27.1; exact embedded MDNS
replacement/sum confirmed via go version-m. Local binary SHA256
4b7d0ecf68be868cd9399f9ca696fdf04c815833dbc7380971618b4e8a6651b4,
116334716bytes. Local base82f55002/vcs.modified=true is expected pre-commit;
this is evidence ONLY, not the eventual published artifact. Linux binary NOT
executed locally and actual CLI output NOT locally verified.

Evidence: parent/v2bx-linux-build-receipt.json and
parent/v2bx-local-validation-receipt.json with raw logs/hashes. Initial helper
version assertion FAILED because -trimpath omits ldflags in metadata, after
the build had already PASSED. Corrected helper reports version literal only,
runtime_cli_version_verified=false. Initial receipt builder then FAILED at
Persian notes decoded using Windowscp1252; explicitUTF8 correction/rerun PASS,
with no tests repeated. Latest diffcheck/notes whitespace/module-diff guards
PASS. Full suite/hosted checks/physical node tests are not claimed run here.

## Active handoff - 2026-10-31 - Codex - V2bX v1.12.1 MDNS pin LOCALLY VALIDATED; publication pending root

Owner's authorized release integration is prepared on local branch
codex/v2bx-mdns-20261031, base dev_new82f55002 (publicv1.12.0). No commit,
push, tag, workflow dispatch or production server update by this subagent.
Root agent coordinates source commits/remote release after Linux CI. Prior
Claude PR24/MasterDnsVPN PR9 implementations retain their authorship.

Exact task-authored V2bX files (ALL UNCOMMITTED):
- go.mod: only MDNS replace version changed to
  github.com/PoriyaVali/MasterDnsVPN v0.0.0-20261031181923-1a73a5ad59f4,
  source1a73a5ad59f492addb7a85e61c3761a02921968b.
- go.sum: exactly2new verified MDNS checksum entries added; every inherited
  entry retained; no tidy, unrelated module upgrade or runtime source edit.
- docs/releases/v1.12.1.md: exact dependency, server CPU-change scope,
  protocol/auth compatibility, actual local validations, update/version and
  rollback1.12.0; no fixed CPU/speed percentage claim.
- AI_HANDOFF.md: new records prepended, pre-session body byte-exact retained.
MDNS source sum h1:XQXEh4Q1uFdLv85CzQfG5waCSNKLlb9qwGvAEf1OsXk=.

Validation ACTUALLY RUN with cached Go1.27.1 Windowsamd64/jsonv2:
- canonical Go version query and explicit new MDNS module download PASS;
- verified TLS preparation with --allow-download PASS (pinned patch/checksum
  guards, readonly audit.mod graph; ordinary modfiles unchanged by prep);
- go test -race -count3 -timeout3m ./core/mdns PASS1.152s, including configured
  listen address, per-node subscriber mapping, device reports and carried
  traffic across reload; tests used prepared readonly audit.mod;
- go vet ./core/mdns ./api/panel ./limiter PASS;
- full22-target-release-tag set Linuxamd64 CGO0 crossbuild PASS, using
  sing/xray/hysteria2/with_quic/with_grpc/with_utls/with_wireguard/with_acme/
  with_gvisor/mdns/trusttunnel/mihomo, -trimpath and cmd.version=v1.12.1;
- go version-m receipt confirms exact embedded replacement/sum, Linuxamd64,
  CGO0/jsonv2; local main-modulev1.12.0+dirty at82f55002 is EXPECTED because
  files remain uncommitted. Root's eventual commit/tag/build must be rechecked;
- graph guard PASS: go.mod text identical to base except exact version
  substitution, go.sum adds only2MDNS lines. diffcheck/notes whitespace PASS.

Failed/limited validation: initial binary-receipt assertion expected ldflags
in go version-m, but -trimpath omits them; assertion FAILED AFTER successful
crossbuild. Helper corrected to assert version literal only and explicitly
record runtime_cli_version_verified=false. Linux artifact NOT executed; root
can verify actual CLI version in hosted Linux build/release. PowerShell wraps
Go download progress in NativeCommandError text despite actual build exit0;
these were progress messages, not a failed build. Full V2bX suite not rerun
locally; hosted release uses skip_tests=false and must pass before publish.
No claim physical node/operator/full-stack tests or universal CPU improvement.
Known client empty-NOERROR health issue remains outside this server-only bump.

Ignored evidence in parent directory:
v2bx-mdns-download.json, v2bx-tls-preparation.json/.exit,
v2bx-mdns-race.log/.exit, v2bx-mdns-vet.log/.exit,
v2bx-release-build.log/.exit, V2bX-v1.12.1-linux-amd64,
v2bx-linux-build-receipt.json, verify_v2bx_binary.py and record helpers.
Earlier clones/original shared root product files remain untouched here.

## Active handoff - 2026-10-31 - Codex - V2bX MDNS exact pin; validation IN PROGRESS

Root supplied published-source MasterDnsVPN commit
1a73a5ad59f492addb7a85e61c3761a02921968b on multiuser (tag/build publication
still pending Linux CI). Go query resolved canonical replacement version
v0.0.0-20261031181923-1a73a5ad59f4, commit time2026-10-31T18:19:23Z.
Updated go.mod replacement only; root-authored MDNS changes include racer
ownership safety/harness correction over ClaudePR9 CPU work. Original
require masterdnsvpn-go pseudo-version unchanged as its module alias; the
replacement selects the new source. No unrelated dependency upgrades/tidy.

Exact authored files so far, all UNCOMMITTED: go.mod, docs/releases/v1.12.1.md,
AI_HANDOFF.md. go.sum minimal new-checksum resolution next. No V2bX runtime,
updater or configuration sources changed; inherited v1.12.0 features retained.
Root owns remote commit/push/release; this subagent makes no remote mutations.

Go1.27.1 Windowsamd64 is available and canonical version query PASS. Pending:
new module checksum download, verified TLS preparation/audit.mod, focused
core/mdns -race, scoped vet, full release-tag Linuxamd64 crossbuild and
go version-m embedded dependency receipt. Root reports MDNS tests/race passed;
those upstream tests were not rerun by this subagent and are not V2bX checks.
Known empty-NOERROR client health stall remains outside this server-only bump;
no universal CPU benefit or physical node validation is claimed.

## Active handoff - 2026-10-31 - Codex - V2bX v1.12.1 MDNS integration PREPARING

Owner explicitly requests a new MasterDnsVPN release embedded into a new V2bX
version, available through v2bx update. This grants release/integration scope;
root agent coordinates source safety fixes, review and remote publication.
This subagent prepares only this isolated V2bX clone, with no commit/push/tag
or workflow dispatch until root assignment. Existing production servers are
not accessed or updated by this work.

Read repository handoff/status/recent log before changes. No AGENTS.md found.
Fresh clone base dev_new82f55002a1c6e9c524be19f7ebdd2403ee94381a, same as current
public latestv1.12.0 (44assets), created under shared root's ignored .dart_tool.
Local branch codex/v2bx-mdns-20261031. Claude authored prior PR24/runtime
changes; PoriyaVali merged them. Prior agents' work is preserved and not
claimed as this session's implementation. No inherited local changes here.

Exact changed files now (UNCOMMITTED):
- docs/releases/v1.12.1.md: preparation notes, update/rollback commands,
  protocol compatibility and no universal CPU/speed percentage claim.
- AI_HANDOFF.md: this prepend; earlier body retained byte-exact.
Pending files: go.mod/go.sum replacement pin after root supplies final MDNS
source SHA. Current replacement25b103d6a5f4 remains unchanged. No core API or
updater/runtime source changes planned.

Read-only recon: cmd/install_linux.go update fetches PoriyaVali/V2bX/dev_new/
install.sh; installer uses this fork's releases/latest or exact requested
version then V2bX-${arch}.zip. Public latestv1.12.1 with complete44assets will
be available via v2bx update; explicit v2bx update1.12.1 supported. Release
workflow manual tag input defaults skip_tests=false, tests before draft,
22target builds,44archive/digest assets, --latest only after all builds,
then matching Docker linux/amd64 andlinux/arm64. cmd.version injected by
ldflags; no source version constant must be changed.

Required validation prepared: Go1.27.1/jsonv2, verified TLS dependency prep
with audit.mod and readonly graph, focused core/mdns -race (listen IP,
cross-node users, traffic across reload), scoped vet and all-release-tag
Linuxamd64 build. Hosted default release validation additionally covers
installer/CLI, all core registration/build, race integration and certificates.
No new tests/builds have run yet; final pin is required first. No Linux native
runtime/physical server or full-stack proof claimed. Initial exploratory
reads referenced absentv2bx.sh/AGENTS.md/docker.yml and node_test.go or wrong
script directory/wildcard; corrected to actual paths; no code mutated by them.

## Active handoff - 2026-10-30 - Codex - v1.11.0 AND DOCKER RELEASED / VERIFIED

Completed the owner's request to publish all completed Mihomo/V2bX changes
with new versions WITHOUT repeating tests. V2bX v1.11.0 is public, stable and
latest: https://github.com/PoriyaVali/V2bX/releases/tag/v1.11.0
Published at 2026-10-30 16:05:34 UTC. The tag points to the exact built source
686092e68a04369701ef7e078cf1570fae1378b6 and includes PR23 (merge 5289fea),
the managed Sudoku/Snell implementation authored by Claude. Codex performed
the merge and authored release wiring/docs; prior checks remain prior evidence.

All 22 platform builds succeeded in 41084504578. All 44 assets (22 archives and
22 digest files) are uploaded and nonempty. Exact names, release notes, latest
state, tag/source and SHA256 agreement with GitHub asset digests were checked.
No product binaries were executed. Tests were intentionally NOT rerun.

Docker run 41086719000 succeeded for linux/amd64, linux/arm64 and manifest merge,
on the same source SHA. Public registry metadata independently confirms both:
ghcr.io/poriyavali/v2bx:v1.11.0
sha256:f747815f77d6839ddb6e0679dfd8c325e3867242e12ad7b7281dc80dd9383427

Publication incidents and fixes (no rebuild/test reruns): initial publish job
was skipped through the intentionally skipped validation dependency. Fixed its
condition and added completed-draft recovery in 74a7e48. Recovery 41086443868
failed because the unpublished draft's REST tag endpoint returned 404; corrected
authenticated draft lookup in 5d6600c. Recovery 41086684810 then checked all
original builds/assets/source and published successfully. These workflow-only
fixes are on dev_new after the product tag; the tag was not moved. YAML and
embedded Python parsing, staged diff checks and the actual recovery passed.

Exact authored files, committed and pushed before this final receipt:
- .github/workflows/release.yml
- .github/workflows/publish-ready-release.yml
- docs/releases/v1.11.0.md
- AI_HANDOFF.md
This final handoff is documentation after publication. No runtime/source changes
were added after the built product commit. Existing earlier clones preserved.
Shared root AI_HANDOFF.md records companion Mihomo v1.19.32-dm5 (also public,
ten binaries plus SHA256SUMS, all checksums verified). No app or server deploy.

Evidence in ignored C:/Users/dr mobile/hiddify-app/.dart_tool/core-release-20261030/:
v1.11.0-publication-receipt.json, container-publication-receipt.json,
publication-receipt.json and failed-recovery-41086443868.log (masked by GitHub).
Remaining validation limits: no fresh runtime/full-stack tests, by request;
prior author-reported 371/373 full-stack checks had two MDNS environment address
clashes, unchanged here. Earlier status snapshots below are preserved as history.

## Active handoff - 2026-10-30 - Codex - v1.11.0 PUBLIC; Docker/final receipt in progress

PUBLIC2026-10-30T16:05:34Z,44assets,tag/source686092e68a04369701ef7e078cf1570fae1378b6.
Includes ClaudePR23 via merge5289fea(Sudoku/Snell), all22platform buildsPASS.
Recoverylookup repair5d6600c2a98297fabe9e2224ea9d1f03a100a64c committed/pushed;
YAML/embeddedPythonparse anddiffcheckPASS. Recovery41086684810SUCCESS checked
all22builds/44assets/source and published without rebuild or repeated tests.
Previous41086443868failure and publishskip are preserved below for audit.
Docker41086719000running at exactv1.11.0source. Asset checksum receiptPENDING.
CompanionMihomov1.19.32-dm5 public/verified. This receipt UNCOMMITTED.

## Active handoff - 2026-10-30 - Codex - Recovery draft lookup correction; no product rebuild

Recovery workflow committed/pushed74a7e4880b010124b974515592bbe93f366225b9.
Run41086443868FAILED before publication: source-run/22build checks passed,
but RESTreleases/tags/v1.11.0 returned404 for this unpublished draft. No release
orDocker change. Authenticated release listing confirms draft429214684,
tagv1.11.0, exact686092e source and44assets. Fixed
.github/workflows/publish-ready-release.yml to list authenticated releases and
select exacttag, preserving all source/asset gates. AI_HANDOFF.md updated.
This repair UNCOMMITTED at entry; syntax/diff checks and retry PENDING.
No tests or product builds rerun. Original completed22build run41084504578
and44assets preserved; Mihomov1.19.32-dm5 public/verified.

## Active handoff - 2026-10-30 - Codex - All v1.11.0 assets built; publish-skip recovery

Run41084504578 completedSUCCESS with22successful platform builds, release
draft jobSUCCESS, validation intentionallySKIPPED. Publication was ALSO SKIPPED:
the publish job's ordinary if inherited the transitive skipped validate job.
All44assets are uploaded; draft remains unpublished. This is release wiring,
not a product-code/build failure. No tests were rerun. Mihomo dm5 is PUBLIC
and its11assets/tag/notes/SHA256checks were verified successfully.

UNCOMMITTED repair files:
- .github/workflows/release.yml: publish uses !cancelled() plus explicit
  successful release/build dependencies, bypassing transitive skip propagation.
- .github/workflows/publish-ready-release.yml: dispatch-only recovery checks
  original successful release run, all22successful builds, matching draftSHA,
  44nonempty assets in22archive/digest pairs; publishes withGITHUB_TOKEN and
  dispatchesDocker without rebuilding or repeating tests.
- AI_HANDOFF.md: this entry plus earlier release receipts.
Shared HiddifyAI_HANDOFF also updated. Both YAML files and embedded recovery
Python parsePASS; diffcheckPASS. Publication/recovery/Docker PENDING.
Product source/version stays at
686092e, exactly the source already built. No server deployment.

## Active handoff - 2026-10-30 - Codex - v1.11.0 preparation; NO repeated tests

BUILD UPDATE:41084504578 validateSKIPPED, release draftready,7/22builds done
at latest poll;16uploaded assets (polls differ slightly). No publication yet.
User asks aboutPR23: fresh metadata confirms MERGED5289fea at15:49:15Z;
released source686092e descends from this merge and includesSudoku+Snell.
CompanionMihomov1.19.32-dm5 nowPUBLIC(10binaries+SHA256SUMS). Tests not rerun.

COMMITTED/PUSHED686092e68a04369701ef7e078cf1570fae1378b6, Codex authorship,
normal non-force push. Release41084504578 queued at sameSHA withskip_tests=true.
Hosted build/publication/Docker PENDING. This receipt itself is UNCOMMITTED.

Owner authorizes release of all completed Mihomo/V2bX changes without repeating
tests. Fresh clean isolated clone; dev_new2f01966/latestv1.10.1 inspected before
edits. PR23, Claude implementation at3fcbf51, already had22platform builds,
Race/vet and2Docker architecture checks green. Codex merged it with expected
head lease and [skip ci], merge5289fea587c982033dd6582aa96fd710758dcf6e.
Implementation attribution stays with Claude; Codex authors release wiring.

Exact preparation files (UNCOMMITTED, no release yet):
- .github/workflows/release.yml: manual skip_tests boolean defaultfalse;
  skip only the validation job when explicitly requested, retain draft/build
  completeness gates and default tests. Needed because owner forbids rerun.
- docs/releases/v1.11.0.md: new managed Sudoku/Snell nodes and prior evidence.
- AI_HANDOFF.md: newest entry, older records preserved.
Shared root C:/Users/dr mobile/hiddify-app/AI_HANDOFF.md also records work.
YAML parsing, skip_tests defaultfalse check and git diff --check PASS.
Actual builds/assets still PENDING. NO tests run.
Prior author-reported371/373fullstack audit has2MDNS environment address clashes;
no new validation claim. No server, panel, firewall or certificate deployment.
Mihomo companion v1.19.32-dm5 also being packaged. Old source clones untouched.

## Active handoff - 2026-10-24 - Codex - CLI restart readiness fixture repair; v1.9.3 still unpublished

Port fixture repair committed/pushed cb223d8. Run40075536034 FAILED at CLI
TestServerRejectedCoreReloadKeepsDNSNode line127, final probe AFTER valid
restart. Startup and rejected-config immediate probe passed. Source of pinned
MasterDnsVPN server/server.go107 explicitly documents Start returns at once,
starts inner.Run in goroutine; node/server logs can precede UDP bind. This
test already passed prior7246735 Linux run; evidence now demonstrates missing
readiness synchronization, not certificate reload failure. Full failed job log
saved in shared ignored .dart_tool/v2bx-release-1.9.3/failed-test-run-
40075536034.log. Gate skipped draft/build/publish again; no version shipped.

Material paths: cmd/server_reload_integration_test.go awaits actual DNS reply
within5s ONLY after initial start and valid restart, keeps immediate probe
after rejected config, dumps server log on DNS failure. .github/workflows/
test.yml repeats this actual binary test3times under Race (2m bound).
AI_HANDOFF.md records rationale/status. No production-code change. Local
cmd Race checks PASS1.982s (actual-binary integration skipped locally; host
binary unset), workflow YAML parse/gofmt/diffcheckPASS. Hosted Linux actual-
binary repeated validation pending; do not claim skipped local integration
passed. These3paths UNCOMMITTED at entry.

## Active handoff - 2026-10-24 - Codex - Linux CI caught shared-port fixture collision; release still blocked

Run40074451673 at committed/pushed72467355d7a1bbc3a47740042e1beaaf731d2bb4
proved Linux preparation repair (10Python tests + real patch application),
installer tests, whole/release-tag builds, command reload, vet, update, AnyTLS/
QUIC authentication/retirement, cached-connection and whole Race suite PASS.
Explicit12packageRace+QUIC step FAILED only core/sing's existing
TestSing_Hysteria2ProberSeesDecoySite: freeUDPPort selected a TCP-busy port;
cover bind EADDRINUSE followed by TCP connect refused. Other11packages PASS.
No data race/certificate-rotation failure reported. Native/public limits still
apply. Release gate correctly skipped draft/build/publish; v1.9.3 unpublished.
Raw failed Linux job log saved in shared ignored release evidence directory.

Material edit core/sing/decoy_hy2_test.go: cover tests now select shared TCP/UDP
port, reserving TCP while checking UDP. Keep actual HTTPS/HTTP3/retirement
assertions. UDP-only certificate probe helper unchanged. No production-code
edit. Both cover tests repeated30times with Race+QUIC PASS2.921s; whole Sing
Race+QUIC PASS18.271s; gofmt/diffcheckPASS. Hosted full retry pending. This
test repair UNCOMMITTED at entry; prior7246735 remains remote head.

## Active handoff - 2026-10-24 - Codex - v1.9.3 cancelled; repair Linux preparation and require tests

Owner cancelled run and explicitly replaced no-test preference with WITH TESTS.
Earlier commit441cb14052f1bbdf0845ea02604039dcc49f9f94 remains published on
dev_new; run40073960927 CANCELLED with multiple preparation failures. Draft
v1.9.3 has zero assets and is NOT published. Attempted cancellation after
status changed returned already completed; no extra mutation. Logs of Windows
amd64 and LinuxMIPS targets show identical Linuxrunner Permission denied at
git apply, before Go build. Root cause: shutil.copytree retains read-only Go
cache DIRECTORY modes; script only made files writable. Earlier Windows-only
preparation tests missed actual POSIX directory permissions.

Material repair paths:
- scripts/prepare_tls_dependencies.py: make_staging_writable changes owner
  write/search bits on copied directories and files only, rejects links;
  original cache remains untouched and hash checks remain enforced.
- scripts/test_prepare_tls_dependencies.py: real Git patch of nested read-only
  copied tree, including empty directory, checks original cache bytes/modes.
- .github/workflows/test.yml: callable workflow; explicit all12certificate
  packages with Race+QUIC, in addition to full existing checks.
- .github/workflows/release.yml: publishing invokes Test first; draft and all
  builds depend on validation. Resume existing draft without replacing any
  published release; do not build after cancelled/failed prerequisites.
- docs/releases/v1.9.3.md: owner now requires tests; document gate/permissions.
- AI_HANDOFF.md: this record. Root shared handoff also updated.

Validation update before commit: all10script safety tests PASS, including new
readonly-directory regression on Windows; fresh independent full dependency
preparation/hash/modfile checks PASS; all3workflow YAML parse PASS; diffcheck
PASS. Twelve-package local Race+QUIC running, not yet claimed passed. These
six paths are UNCOMMITTED at this entry; hosted Linux Test gate will precede
any release builds. No claim that earlier local checks
proved Linux permission correctness. NativeTT/publicACME/DNS/OCSP limits
still apply. Prior audit deliveries/source checkout preserved. No server work.

## Active handoff - 2026-10-24 - Codex - v1.9.3 publication authorized; no repeated tests

Owner explicitly requested push to GitHub and quick v1.9.3 build/release,
without rerunning tests already completed. Target PoriyaVali/V2bX dev_new
freshly read at bb5ccfca6b9d56c0269d6bafe9bdc639a6db0191; v1.9.3 absent.
Verified all 59 reviewed candidate path hashes and exact packaged diff before
release edits. Prior audit delivery remains unchanged. Historical local-only
entries below describe their state at that time, not current authorization.

Release preparation material changes beyond the reviewed 59-path candidate:
- Dockerfile: install git/Python in builder, prepare same verified TLS module
  graph as release binaries, build readonly through audit_mod, inject VERSION.
- .github/workflows/Publish Docker image.yml: pass ref version to Docker build
  and explicit contents-read/packages-write permissions for image publication.
- README.md: link current v1.9.3 notes.
- docs/releases/v1.9.3.md: fixes, upgrade, required source build preparation,
  completed earlier validation and explicit native/public verification limits.
- AI_HANDOFF.md: this release record (already among original candidate paths).

Decision: commit reviewed fixes plus release wiring with [skip ci] so push
does not rerun tests or duplicate builds, then manually dispatch existing
release.yml with tag v1.9.3 and notes. Its draft remains unpublished until
all platform binaries upload; then existing workflow dispatches Docker build.
No production source changes to shared hiddify-app checkout. No server action.

Validation: original source/artifact binding PASS; repository/branch/tag and
authenticated CLI write access read; release/Docker workflows inspected.
No tests/vet rerun. New Docker wiring will be validated by actual build only;
native TT execution and public HTTP01/DNS01/OCSP remain unverified. GitHub
connector lacks release/dispatch writes (workflow collection read rejected);
authenticated gh CLI and normal non-force Git push used for missing actions.
Status at entry: release edits UNCOMMITTED; commit/push/build still pending.

## Active handoff - 2026-10-24 - Codex - ALL-core local candidate validated; native/public runtime UNVERIFIED

Final packaging check: raw dependency patch context indentation triggered
whitespace warnings after intent-to-add. A raw-patch-only .gitattributes
exemption preserves LF/SHA data; repaired Go sources still use gofmt and
complete source-hash verification. Final diffcheck passed. An initial handoff
note insertion used a mismatched text anchor and made no changes; corrected.

OWNER OBJECTIVE: verify certificate recognition and renewal in every V2bX
core; user explicitly said continue. Fresh connected GitHub reads today still
pin dev_new and Latest v1.9.2 to bb5ccfca6b9d56c0269d6bafe9bdc639a6db0191.
Root and scoped Codex agents own these local repairs; original published base
was Ahmad Charghani's work. No commit/push/PR/tag/release/live-node/firewall/
certificate-authority operation. Original clean7199d4b checkout and previous
out/v2bx-trusttunnel-20261023 delivery verified preserved. Shared app production
source/build unchanged; only shared root AI_HANDOFF tracked edit.

STATUS: complete local audit/repair candidate, UNCOMMITTED, NOT production-
validated. Remaining real nativeTT/Linux and publicACME/DNS/OCSP tests are
explicitly unperformed. Full report docs/certificate-lifecycle-audit-2026-10-24.md
supersedes historical October23 certificate architecture. Review delivery
C:/Users/dr mobile/hiddify-app/out/v2bx-certificate-audit-20261024 contains
fix.patch, audit.md, README.fa.md and verification.json. No binary shipped.

Decisions/findings:
- Shared common/certmanager, retained node public aliases. Validate keypair,
  domain/SAN/time/serverAuth or Any or unrestrictedEKU; client-only/unknown-only
  usages fail. ACME accounts persist. Managedselfsigned does not satisfyhttp/dns.
  Renew configured domain30days early, check6h; explicitDNS wildcard supported,
  HTTPwildcard rejected. Self IP SAN and combinedPEM including Windowscase
  aliases repaired. Shared operation lock plus rollback protects installation.
- Renewal follows mode/security transitions; cert preparation precedes listener
  retirement. Failed prep preserves published coreinfo, still enforces user
  revocations. Config rejects conflicting managed domain/path ownership.
- TT now sharedmanager self/http with persisted account and healthy reuse,
  nativewizard provided-only immutable snapshots. Managedchecks6h/failretry1h;
  externalfilechanges5s validated, atomic hosts commit+queued process-safeHUP.
  Partial/bad replacements preserve native snapshot; no oldloop commit after
  shutdown. Source fingerprint separates modes/hostnames. No snapshot pruning.
- Actual SingTLS cert/config races fixed with synchronization, coherent pair
  loading, relativepath anchoring and bounded polling fallback. Initial QUIC
  frozenconfig suspicion DISPROVED; real originalQUIC reload worked.
- Actual Xray permanent reloadstop on readerror, expiredcandidate publication
  and unsafepointer fixed using immutable retryable sources. Configured domain
  permits obsoleteSAN removal; generic sources preserve original identities.
  Async OCSP uses bounded client. Corepreflight validates enabled modes.
- HY2 strict modes and cloned expandedpaths cover actual QUIC+automaticTCP+
  configured HTTPSmasquerade. Loader/covers retain valid configured identity.
- Windows atomicreplace bounded retry tested with actual deny-delete handle;
  permanent failure preserves file. Original Windows rename failure recorded.
- Dependency source repairs are tracked minimal patches+JSON hashes/provenance,
  not1042+990vendored files. Script verifies full Go moduleh1, all files,
  patch before/after hashes, immutable preparedtrees/reversechecks and actual
  Go-selected replacements. Normal go.mod/sum remain unchanged. Test/release
  workflow SOURCE explicitly prepares/uses modfile, report output ignored.
  Plain Go without preparation still selects original unpatched dependencies.

Actual FINAL validation on Go1.27.1/jsonv2/Windowsamd64:
- Latest combined -race -tagswith_quic:12packagesPASS,575pass events incl
  subtests/4skip/0fail. Skips2publicACME,1Linuxsocket,1cmd requireshostbinary.
  Removed obsolete two Xraycert-race skips; both pass in final combined run
  and standalone. Sing19.303s, Xray58.065s, HY2 9.297s, TT22.938s.
- Actual CA+hostname-verified TLS/QUIC serial changes: Sing4TCP/3QUIC;
  Xray3TCP; HY2 QUIC+cover+customHTTPS. Invalid/missing/mismatch/expired/
  future/wrongSAN/EKU candidates keep old certificate and recover to new.
  Shared fakeissuer tests actual TLS with correct request/domain/environment/
  due windows/accounts/retry/recovery/combinedpaths; no public challenge proof.
- Scoped vet on same12packagesPASS after final strengthening. All-release-tags
  Linuxamd64 crossbuildPASS. Both real TT native integration tests compiled
  forLinux, NOT executed. Explicit local Xraydependency TLS tests passed under
  race before lastunknownEKU strengthening; final whole-core tests exercise
  current dependency including unknownEKU rejection. No full upstream claim.
- Python9 safetytestsPASS; final dependency prep + idempotentcheckPASS.
  Independent final second preparedtree reproduced byte-identical complete
  source manifests (Xray1042files,Sing990files). Modified workflow YAML parse
  PASS; hostedCI NOT run. ChangedGo gofmt clean and diffcheckPASS.
- Prior87isolated installer cases preserved with unchanged installer sources;
  not falsely claimed rerun during latest certificate pass.

Failures/limits preserved: earlier originalSingTCP race red4protocols;
generic candidate/IP/combinedPEM/HY2literalpaths/unknownmode redtests corrected.
Earlier full upstreamXray TLS test ran inherited externalECH test and FAILED/
panicked; only subsequent explicitlocal tests passed. Preparation initially
rejected stale patchSHA; Windowsautocrlf fixture mismatch corrected. First
combined final PowerShell unquoted modfile argument failed BEFORE tests,
corrected quoted command. Documentation context mismatch corrected. Original
failed logs/staging retained; previous handoffs retain earlier SDK/test fixture
failures. Last serverAuth audit also closed unknown-onlyEKU hotload gap in
all four consumers, regenerated dependency metadata and reran final12packages.
No publicACME/HTTP01/DNS01/OCSP, nativeTT runtime, everycustomOriginalPath/
transport/ECH/authorityissuance configuration or hostedCI evidence.
In-flight Lego/DNS requests are not cancelled by periodicTask.Close and may
delay shutdown until provider timeouts. File/provided renewal external-owned.
Do not say all production renewals are proven or publish this candidate as
fully validated merely because local checks passed.

Exact changed target paths (including prior patch and two moved test files):
- .gitattributes
- .github/workflows/release.yml
- .github/workflows/test.yml
- .gitignore
- AI_HANDOFF.md
- common/certmanager/cert.go
- common/certmanager/cert_automation_test.go
- common/certmanager/cert_lifecycle_test.go
- common/certmanager/lego.go
- common/certmanager/lego_files_test.go
- common/decoy/decoy.go
- common/file/atomic.go
- common/file/atomic_windows_test.go
- common/tlscert/hostname_test.go
- common/tlscert/loader.go
- conf/certificate_paths.go
- conf/certificate_paths_test.go
- conf/conf.go
- core/hy2/certificate_lifecycle_test.go
- core/hy2/config.go
- core/hy2/node.go
- core/sing/certificate_lifecycle_test.go
- core/sing/certificate_quic_test.go
- core/sing/node.go
- core/trusttunnel/certificate.go
- core/trusttunnel/certificate_test.go
- core/trusttunnel/certificate_usage_test.go
- core/trusttunnel/config.go
- core/trusttunnel/config_generation_test.go
- core/trusttunnel/native_integration_test.go
- core/trusttunnel/node.go
- core/trusttunnel/startup_test.go
- core/trusttunnel/supervise_test.go
- core/trusttunnel/trusttunnel.go
- core/trusttunnel/user.go
- core/xray/certificate_lifecycle_test.go
- core/xray/decoy_e2e_test.go
- core/xray/inbound.go
- docs/certificate-lifecycle-audit-2026-10-24.md
- docs/trusttunnel-certificate-audit-2026-10-23.md
- install.sh
- internal/certtest/certtest.go
- node/cert.go
- node/cert_automation_test.go
- node/certificate_tasks_test.go
- node/controller.go
- node/lego.go
- node/lego_files_test.go
- node/node.go
- node/task.go
- patches/sing-box-tls-lifecycle.json
- patches/sing-box-tls-lifecycle.md
- patches/sing-box-tls-lifecycle.patch
- patches/xray-tls-lifecycle.json
- patches/xray-tls-lifecycle.md
- patches/xray-tls-lifecycle.patch
- scripts/prepare_tls_dependencies.py
- scripts/test-trusttunnel-cert-prereqs.sh
- scripts/test_prepare_tls_dependencies.py

## Active handoff - 2026-10-24 - Codex - ALL-core certificates: combined checks PASS; packaging IN PROGRESS

Resumed at owner's explicit continue. Original published bb5ccfc and prior
12-file patch remain preserved; no commit/push/release/server/ACME issuance.
Own isolated source <local workspace>/V2bX-trusttunnel-20261023. New scoped agents
completed reproducible dependency prep, shared manager review and dedicated
Hysteria2 live TLS tests. Root completed Sing/Xray integration, validated
certificate snapshots, path ownership guards and CI build graph selection.

Actual final combined Go1.27.1/jsonv2 race (with_quic) PASS12packages:
572 pass events including subtests,6skip,0fail. Skips: two explicit publicACME,
one cmd test requiring built host binary, one Linuxsocket test, two historical
XrayTLS race skips. Removed those two obsolete skips and separately reran both
Xraydecoy tests under race PASS1.169s, so they are now exercised.
Shared manager/controller review full racePASS; nine offline preparation tests
PASS; actual prepared full-tree module checks + idempotent checksPASS. Scoped
vetPASS. Full ALLrelease-tags Linuxamd64 crossbuildPASS and native TT tests
crosscompilePASS, NOT run. Normalgo.mod/go.sum unchanged; CI test/release source
now explicitly prepares pinned SHA256-verified patches and uses audit.mod.
Plain Go without preparation still uses unpatched pins. No hostedCI run.

Concrete repaired defects: TT no renewal/no externalfilewatch; Xray reload
permanently stopping on read failure and cert-pointer race; SingTLS race during
rotation; generic wrongSAN/time/client-onlyEKU candidate acceptance; self IP
SAN/combinedPEM/self->ACME reuse; renewal scheduler mode/security transitions;
livecore retained on certificate preparation failure with revocations enforced;
samepath/domain conflicts rejected; HY2 unknown mode and literal placeholders.
Managedhttp/dns reuse account, renew30d early at6h; self regenerate when due.
File/provided issuance remains external; validated hot reload is supported.
TT immutable snapshots and queued SIGHUP keep failed replacements from active
native config. Snapshot history not automatically pruned.

Earlier SingQUIC stale-pointer hypothesis DISPROVED by actual three-protocol
rotation tests; actual constructor already uses dynamicGetConfigForClient.
Baseline original SingTCP rotation race reproduced in four protocols. Actual
Xray missing->restored still stale and expired replacement reproduced before
repair. Initial generic-manager red tests and HY2 path/mode failures corrected.
Initial full upstream XrayTLS test encountered inherited external ECH test
and FAILED/panicked; only explicit local dependency tests subsequently passed.
No claim full upstreamTLS package passed. Earlier Windows concurrent rename
failure now addressed by bounded transient Windows atomic-replace retry with
real handle-sharing testsPASS; current full loader racePASS.
Preparation initially rejected stale patch hashes; corrected metadata and
Git CRLF handling. First combined final command passed literal -modfile=$mod;
failed BEFORE tests. Quoted argument corrected; successful run above. Failed
logs/staging preserved. Public ACME/DNS/OCSP and real TT runtime remain untested;
in-flight Lego/DNS work may delay shutdown until provider timeouts. Current
source is local candidate, not a production-validated stable release.

Exact current changed target paths (including prior patch and moved tests):
- .gitattributes
- .github/workflows/release.yml
- .github/workflows/test.yml
- .gitignore
- AI_HANDOFF.md
- common/certmanager/cert.go
- common/certmanager/cert_automation_test.go
- common/certmanager/cert_lifecycle_test.go
- common/certmanager/lego.go
- common/certmanager/lego_files_test.go
- common/decoy/decoy.go
- common/file/atomic.go
- common/file/atomic_windows_test.go
- common/tlscert/hostname_test.go
- common/tlscert/loader.go
- conf/certificate_paths.go
- conf/certificate_paths_test.go
- conf/conf.go
- core/hy2/certificate_lifecycle_test.go
- core/hy2/config.go
- core/hy2/node.go
- core/sing/certificate_lifecycle_test.go
- core/sing/certificate_quic_test.go
- core/sing/node.go
- core/trusttunnel/certificate.go
- core/trusttunnel/certificate_test.go
- core/trusttunnel/config.go
- core/trusttunnel/config_generation_test.go
- core/trusttunnel/native_integration_test.go
- core/trusttunnel/node.go
- core/trusttunnel/startup_test.go
- core/trusttunnel/supervise_test.go
- core/trusttunnel/trusttunnel.go
- core/trusttunnel/user.go
- core/xray/certificate_lifecycle_test.go
- core/xray/decoy_e2e_test.go
- core/xray/inbound.go
- docs/trusttunnel-certificate-audit-2026-10-23.md
- install.sh
- internal/certtest/certtest.go
- node/cert.go
- node/cert_automation_test.go
- node/certificate_tasks_test.go
- node/controller.go
- node/lego.go
- node/lego_files_test.go
- node/node.go
- node/task.go
- patches/sing-box-tls-lifecycle.json
- patches/sing-box-tls-lifecycle.md
- patches/sing-box-tls-lifecycle.patch
- patches/xray-tls-lifecycle.json
- patches/xray-tls-lifecycle.md
- patches/xray-tls-lifecycle.patch
- scripts/prepare_tls_dependencies.py
- scripts/test-trusttunnel-cert-prereqs.sh
- scripts/test_prepare_tls_dependencies.py

## Active handoff - 2026-10-23 - Codex - LOCAL PATCH VALIDATED; native runtime pending

Objective: deeply audit and repair TrustTunnel configuration, bootstrap users
and initial reload on V2bX v1.9.2. Base is exact dev_new/Latest
bb5ccfca6b9d56c0269d6bafe9bdc639a6db0191, authored by Ahmad Charghani.
Original <local workspace>/V2bX at 7199d4b and all shared app work preserved.
This isolated branch is fix/trusttunnel-startup-20261023. Codex/root and scoped
Codex agents own this patch; prior agent work is not claimed as ours.

STATUS: uncommitted local source only, no push/PR/tag/release/server deployment.
Linux runtime authentication and public ACME remain UNVERIFIED. Do not treat
the locally cross-built V2bX executable as an approved production release.

Exact changed files (12):
- AI_HANDOFF.md
- .github/workflows/test.yml
- core/trusttunnel/config.go (new)
- core/trusttunnel/config_generation_test.go (new)
- core/trusttunnel/native_integration_test.go (new)
- core/trusttunnel/node.go
- core/trusttunnel/startup_test.go (new)
- core/trusttunnel/supervise_test.go
- core/trusttunnel/user.go
- docs/trusttunnel-certificate-audit-2026-10-23.md (new)
- install.sh
- scripts/test-trusttunnel-cert-prereqs.sh (new)

Decisions:
- Honor numeric Options.ListenIP; :: default matches conf; bracket IPv6.
- Require explicit self-signed/letsencrypt/provided and required fields; bound
  wizard to five minutes and do not log potentially secret stdout/stderr.
- TrustTunnel still uses panel hostname/cert settings. Generic CertConfig is
  not silently translated. Provided cert/key must match and cover hostname SAN;
  correct the native wizard's CN-derived main hostname, preserving TOML keys.
- A fresh unadvertised 256-bit bootstrap password is written before EVERY
  endpoint launch and for zero panel users. Empty credentials are rejected by
  native parsing and would retain removed users on failed reload; do not blank.
- Serialize snapshot/replacement/signal/launch. Queue updates until readiness
  for the exact process, replay once ready, clear stale readiness after exit.
- Reject UUIDs requiring escaping/trimming before state changes. Use private
  unique same-directory temporary credentials and atomic replacement.
- Installer rejects invalid certificate modes/missing parameters before saving
  config; intentional offline warning policy and unreadable-path warning remain.

Validation actually performed with cached Go1.27.1 and correct GOROOT:
- Baseline and modified TrustTunnel suites PASS.
- Final race: trusttunnel 74, panel95, conf24 PASS events including subtests;
  no fail/skip events in these packages. TrustTunnel duration19.345s.
- Broad race node/cmd/sing/xray PASS. First command accidentally named missing
  core/hysteria2; corrected path is core/hy2, so initial aggregate exit1 was
  NOT a full pass. Separate final hy2 full race rerun PASS1.499s.
- go vet trusttunnel/node/cmd/panel/conf PASS exit0.
- New installer prerequisites17 + existing wizard5 + release-version20 +
  install/update/PID45 =87 isolated shell scenarios PASS. Syntax checks PASS.
  Git Bash and existing 7-Zip fixture shim were used, with space-free TMPDIR;
  no real installer/network/firewall/service operations were executed.
- Native integration test cross-compiled for Linux amd64 PASS; real endpoint
  NOT executed. Full Linux amd64 V2bX with ALL release tags cross-built PASS,
  CGO0/jsonv2, exact bb5ccfc vcs.modified=true. No go.mod/go.sum change.
- Provided SAN-only/different-CN/name mismatch/key mismatch/missing/invalid PEM,
  preserved TOML settings, ListenIP, mode/input, startup/deferred replay,
  obsolete readiness, empty-user replacement and credential validation covered.
- Focused certificate setup/panel contract tests and actual local TLS loader
  handshake/rotation/domain tests PASS. Per-protocol live auth not all tested.
- Changed Go files gofmt clean; git diff --check PASS. Untouched older files
  in this package have formatting differences and were preserved.

Failed/limited validation:
- Full common/tlscert FAILED TestLoaderConcurrentSelectionAndRotation on
  Windows concurrent file replacement (Access denied). Loader/file sources
  unchanged. Full package NOT claimed passing.
- Initial hy2 two cover tests FAILED because UDP-selected ports49670/49671
  were already occupied by existing system TCP listeners. Read-only socket
  evidence identified this; no existing process was stopped. Focused rerun and
  final whole hy2 race rerun PASS on newly selected ports.
- An agent's first Go attempt used default1.25.12 and failed before tests; fixed
  SDK path. Iterative config test initially wrongly required random username;
  corrected to assert random 256-bit password. A transient unused import during
  editing was corrected before final checks. Audit JSON counter initially
  assumed UTF8; PowerShell Tee writes UTF16; BOM-aware reader corrected it.
- No working Linux runtime/native binary here: WSL disabled, cargo/Docker not
  on PATH. Existing source comments about old live validation are historical,
  not new runtime evidence. Opt-in native test command is in the audit report.
- Public issuance/renewal, DNS challenges and remote production configuration
  remain untested. Explicit generic CertConfig for a manually configured
  TrustTunnel node can still trigger generic controller cert work; normal
  configure wizard avoids that contradictory configuration. Documented boundary.

Audit logs and local cross-builds are in the shared app workspace's ignored
.dart_tool/v2bx-trusttunnel-20261023/audit. Shared durable record also updated:
C:/Users/dr mobile/hiddify-app/AI_HANDOFF.md. Reviewable patch/report delivery:
C:/Users/dr mobile/hiddify-app/out/v2bx-trusttunnel-20261023.
