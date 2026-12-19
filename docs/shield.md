# V2bX's attack shield

Nodes are attacked: connection floods meant to exhaust the server until an
admin has to restart it, port scans, malformed packets, and services left
listening that should not face the internet. The shield defends every node on
every core automatically. It needs no settings and changes nothing users see.

It runs wherever the machine has nftables (`apt install nftables`, installed by
`install.sh`) and V2bX may change the firewall (root or `CAP_NET_ADMIN`, which
the systemd unit grants). Elsewhere V2bX logs why and runs as before.

## What it does

All rules live in one nftables table, `inet v2bx_shield`, and touch only
incoming traffic. Established connections, loopback, private networks and the
ICMP that keeps paths working are never dropped.

**Before connection tracking** (so a flood never fills the kernel's tables):

- Banned addresses are dropped.
- TCP packets no real stack sends, on any port, are dropped: nmap's NULL, FIN
  and Xmas probes, SYN with FIN or RST. Their sender is banned as a scanner
  (below) unless a user signed in from it.

**New connections to a node port**, from an address no user has signed in from:

- More than 20 a second (burst 100) from one address: the address is banned.
- More than 400 open connections from one address: further ones are refused.
- A first ban lasts 10 minutes; each repeat within a day lasts four times the
  previous one, up to 24 hours.

**The port firewall** closes every incoming port nothing needs. It keeps open:

- every node's port, TCP and UDP, on every core (Xray, sing-box, Mihomo,
  Hysteria2, mdns, TrustTunnel);
- SSH: port 22, the ports in `/etc/ssh/sshd_config(.d)`, and wherever sshd,
  dropbear or systemd socket activation listens;
- web servers (nginx, Caddy, Apache, HAProxy, Traefik, ...) and other proxy and
  VPN programs (Xray, sing-box, Hysteria, 3x-ui, OpenVPN, WireGuard, ...)
  running beside V2bX;
- port 80 while a node's certificate is issued over HTTP;
- `Shield.OpenPorts`.

Anything else listening (a database, an open DNS resolver, a test server) is
closed and logged with its program name:
`Shield: closed to the internet: ... closed="3306/tcp (mysqld)"`. Listeners are
looked at again every 30 seconds; the kernel is asked for listening sockets
only (sock_diag), so a node with tens of thousands of connections pays about a
millisecond for it.

**Scanner bots** look for servers by knocking on many ports. Where nothing
listens, no real client has a reason to knock:

- An address that knocks on a fourth port where nothing listens within a day
  is banned as a scanner. Only distinct ports count, so retrying one mistyped
  port never bans anyone.
- Ports anything listens on (whatever the program, even one the port firewall
  closes), node ports, SSH and `OpenPorts` are never counted; neither are the
  ephemeral range (late replies to the server's own connections land there),
  traceroute, DHCP, broadcasts, or addresses users signed in from, CDN edges and
  `AllowList`.
- A banned scanner opens no new connection to any port but SSH (so an admin who
  scanned their own server keeps a way in) and gets no answer to a ping, for
  `MaxBanHours`. Replies to connections the server made pass, and a known user
  sharing the address (a carrier's NAT) still gets in. A user signing in from it
  lifts the ban.
- This works whether or not the port firewall is on, beside ufw or firewalld
  too. `"BlockScanners": false` turns it off.

By default (`"Firewall": "auto"`) the port firewall steps aside when the
machine already has one (ufw, firewalld, an input chain that drops by default),
which then keeps deciding. Beside ufw, a node port ufw does not allow (often
Hysteria's or TUIC's UDP port when only TCP was opened) stays shut whatever
V2bX does; the shield logs it with the command that opens it:
`Shield: ufw blocks these node ports ... blocked="443/udp"`.

## It never cuts off a subscriber

The limits apply to strangers only. Trust is learned, not configured:

- **Users.** Every connection a core authenticates marks its address trusted
  for 30 minutes after the last sign-in, and any ban on it is lifted.
- **Shared addresses.** An address three different users sign in from (a mobile
  carrier's NAT, an office, a relay) is trusted for a day.
- **CDNs and relays.** Behind Cloudflare or a relay the core sees each user's
  forwarded address, never the edge's. Instead the kernel marks an address busy
  once one of its connections has carried real traffic (2,000 packets from the
  client, megabytes), and busy addresses are never limited.
- **The panel.** Every node's `ApiHost` is looked up (again every 5
  minutes) and its addresses are never limited, banned or locked out, so the
  panel's port checks keep working during an attack and never trip the scanner
  trap on a node that is not running yet. A panel behind a CDN is seen by its
  CDN address: add the panel server's own address to `AllowList`.
- **Warm-up.** For the first 3 minutes after a start nothing is banned (an
  address over the limit only loses the excess), so users behind a relay can
  sign in and make it trusted first.
- What the shield learned survives a restart (`/etc/V2bX/shield-state.json`).

**IPv6.** An IPv6 subscriber holds a whole /64 and can rotate through its
addresses at will. Bans, limits, the scanner trap and trust all apply to the
/64, so rotating escapes no ban and a user's next address is trusted too.
`AllowList` entries are matched as written.

## It tightens itself during an attack

The shield samples its counters and the machine every 10 seconds.

- **Defend** starts when 20 or more addresses are banned in a minute, new
  connections jump to eight times their usual rate, or banned addresses keep
  flooding. Limits become three times stricter and bans six times longer. It
  ends after five quiet minutes.
- **Lockdown** starts when the machine is running out of something an attack
  can exhaust: file descriptors or the connection tracking table at 85 %,
  memory nearly gone, or the CPU saturated during an attack. Node ports then
  take new connections only from addresses users signed in from in the past
  week (and CDN edges). Everyone connected keeps going. It lifts after two calm
  minutes. This is what keeps a flood from leaving the server unreachable until
  someone restarts it.
  The lockdown message names what fills the connection tracking table, for
  example `top="97% udp/53 (mdns:13), 2% tcp/2053 (trusttunnel:7) of 28000
  entries"`, so a flood and a node that simply needs more room look different.
- At start it raises kernel settings a flood leans on when they are lower (SYN
  cookies, SYN backlog, accept queue, connection tracking table sized to the
  RAM, and its hash to a quarter of the table so a full table is still searched
  quickly). It never lowers a setting. A setting it cannot raise (the hash,
  inside a container) is logged with the command that raises it.

## MDNS skips the connection tracking table

An MDNS (DNS tunnel) node receives the public resolvers' queries on its port:
hundreds a second, each from a new source port. Tracked, each one is a table
entry for 30 seconds for one question and one answer; on a small server those
entries alone filled the table, and the shield took the full table for an
attack and locked every other node.

So the queries to an MDNS node's port on this server and its answers skip
connection tracking (`notrack`): they never enter the table. A DNS query the
server only routes (a VPN client's or a container's, to a resolver elsewhere)
stays tracked, since masquerade needs it. Nothing is lost: MDNS ports are never
limited anyway, bans and the scanner trap still drop their senders, and the port
firewall still lets them in. The log says
`Shield: MDNS queries and answers skip the connection tracking table`.

Some setups need those entries. Then the queries stay in the table but for 5
seconds instead of 30, and the log says why
(`MDNS queries stay in the connection tracking table, for 5 seconds instead of
30 ... why="..."`):

- a NAT rule that may rewrite the port, or send another port to it (Docker
  publishing it, a redirect from 5353 to 53, any iptables-legacy nat table);
- ufw rate-limiting the port (`ufw limit`);
- another firewall whose input chain drops by default, or iptables-legacy
  filter rules other than ufw's (they may accept only connections they
  tracked).

ufw's and firewalld's usual rules accept untracked packets; beside them, any
other firewall is still checked. The shield checks
again every 5 minutes and when MDNS ports change. If the kernel refuses either
rule, the shield runs without it, as before, and logs a warning; no port is
closed. `"UntrackMDNS": false` keeps MDNS tracked as before.

## What it cannot do

A scanner that spreads its knocks over many addresses, each touching fewer
than four empty ports, or that knocks only on ports something listens on, is
not caught: from the server it looks like ordinary visitors.

No software on the server stops a flood bigger than the server's link: the
packets fill the line before they reach the machine. Against that, only the
provider's or a CDN's DDoS protection helps. The shield makes sure that
whatever does reach the server cannot take it down.

## Settings

Every field is optional:

```json
{
  "Shield": {
    "Enable": true,
    "Firewall": "auto",
    "OpenPorts": ["8080/tcp", "5000-5100/udp"],
    "AllowList": ["203.0.113.10", "198.51.100.0/24"],
    "NewConnPerSecond": 20,
    "NewConnBurst": 100,
    "MaxConnPerIP": 400,
    "BanMinutes": 10,
    "MaxBanHours": 24,
    "TrustMinutes": 30,
    "BlockScanners": true,
    "UntrackMDNS": true,
    "Hardening": true,
    "BlockOutboundSMTP": true,
    "BlockOutboundAbusePorts": true,
    "OutboundScanGuard": true,
    "StealthPing": false
  }
}
```

- `Firewall`: `auto` (default), `on` (close ports even beside another
  firewall) or `off` (never close ports; flood protection stays).
- `OpenPorts`: more ports to keep open, `"8080"` (TCP and UDP), `"8080/tcp"`,
  `"5000-5100/udp"`.
- `AllowList`: addresses and networks never limited (monitoring, your relay
  servers).
- `BlockScanners`: ban scanner bots (default on).
- `UntrackMDNS`: keep MDNS queries out of the connection tracking table
  (default on).
- `BlockOutboundSMTP`: block outbound TCP port 25 to public addresses across
  every core so spam bots behind a subscription cannot blacklist the server IP
  (default on; authenticated mail submission 465/587, loopback, private
  networks and `AllowList` stay open).
- `BlockOutboundAbusePorts`: block outbound connections to worm, telnet and
  UDP amplification ports (TCP 23/135/137-139/445, UDP
  17/19/135/137-139/445/1900/11211) on public addresses across every core
  (default on; loopback, private networks and `AllowList` stay open).
- `OutboundScanGuard`: dampen targeted outbound non-web TCP bursts against any
  single external host (`>40/s burst 80`) to stop outbound port-scan
  blacklisting without touching HTTP/HTTPS/DNS/CDN traffic (default on).
- `StealthPing`: drop ICMP/ICMPv6 echo requests from untrusted strangers while
  `AllowList` and trusted users still receive replies (default off).
- `Enable: false` turns the whole shield off. Changes take effect on restart.

## Commands

- `V2bX shield status`: mode, open ports, bans, banned scanners, trusted
  addresses and dropped packets.
- `V2bX shield unban 203.0.113.7`: lift a ban or a scanner ban now.
- `v2bx` menu, item 17: the same status.

If V2bX was killed rather than stopped, its rules stay until it starts again
or until `nft delete table inet v2bx_shield`.
