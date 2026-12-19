//go:build linux

package shield

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/PoriyaVali/V2bX/common/memguard"
)

func supported() error {
	if _, err := exec.LookPath("nft"); err != nil {
		return errors.New("the nft command is missing; install the nftables package (apt install nftables)")
	}
	if _, err := (execNft{}).List("tables"); err != nil {
		return errors.New("nft cannot read the firewall; V2bX needs root or CAP_NET_ADMIN")
	}
	return nil
}

func readUint(path string) uint64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	return v
}

var cpuMu sync.Mutex
var cpuLastIdle, cpuLastTotal uint64

// cpuBusy is the share of CPU time spent busy since the last call.
func cpuBusy() float64 {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	line, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0
	}
	var total, idle uint64
	for i, f := range fields[1:] {
		v, _ := strconv.ParseUint(f, 10, 64)
		total += v
		if i == 3 || i == 4 { // idle, iowait
			idle += v
		}
	}
	cpuMu.Lock()
	defer cpuMu.Unlock()
	dt, di := total-cpuLastTotal, idle-cpuLastIdle
	first := cpuLastTotal == 0
	cpuLastTotal, cpuLastIdle = total, idle
	if first || dt == 0 || di > dt {
		return 0
	}
	return 1 - float64(di)/float64(dt)
}

func readPressure() pressure {
	var p pressure
	ceiling, available, files := memguard.Resources()
	var lim syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim) == nil && lim.Cur > 0 {
		p.files = float64(files) / float64(lim.Cur)
	}
	if max := readUint("/proc/sys/net/netfilter/nf_conntrack_max"); max > 0 {
		p.conntrack = float64(readUint("/proc/sys/net/netfilter/nf_conntrack_count")) / float64(max)
	}
	p.memoryLow = ceiling > 0 && available > 0 && available < ceiling/12
	p.goroutines = runtime.NumGoroutine()
	p.cpuBusy = cpuBusy()
	return p
}

// harden raises kernel settings a flood leans on. It never lowers one, and
// the change lasts until reboot (V2bX applies it again at every start).
// warnings are settings it could not raise, with the command that would.
func harden() (changes, warnings []string) {
	ceiling, _, _ := memguard.Resources()
	// A conntrack entry is about 320 bytes: 1/32 of the RAM pays for a table
	// a flood is far less likely to fill, within sane bounds.
	conntrack := uint64(262144)
	sockBuf := uint64(4 << 20) // 4 MiB default for small VPS
	if ceiling > 0 {
		conntrack = min(max(ceiling/32/320, 65536), 2097152)
		switch {
		case ceiling >= 2<<30:
			sockBuf = 16 << 20 // 16 MiB for >=2 GiB RAM (QUIC/Hysteria2/TUIC high-BDP)
		case ceiling >= 1<<30:
			sockBuf = 8 << 20 // 8 MiB for >=1 GiB RAM
		}
	}
	for _, s := range []struct {
		key  string
		want uint64
		why  string
	}{
		{"net.ipv4.tcp_syncookies", 1, "answers a SYN flood without filling the backlog"},
		{"net.ipv4.tcp_max_syn_backlog", 8192, "room for half-open connections under a SYN flood"},
		{"net.core.somaxconn", 8192, "room for connections waiting to be accepted"},
		{"net.core.netdev_max_backlog", 16384, "absorbs packet bursts before the NIC ring drops frames"},
		{"net.core.rmem_max", sockBuf, "headroom for high-throughput QUIC/UDP and high-BDP TCP streams"},
		{"net.core.wmem_max", sockBuf, "headroom for high-throughput QUIC/UDP and high-BDP TCP streams"},
		{"net.netfilter.nf_conntrack_max", conntrack, "a connection table a flood cannot fill quickly"},
		{"net.ipv4.tcp_mtu_probing", 1, "prevents PMTUD blackholes on constrained carrier paths"},
		{"net.ipv4.tcp_rfc1337", 1, "protects TIME-WAIT sockets from spoofed RST assassination"},
		{"net.ipv4.icmp_echo_ignore_broadcasts", 1, "ignores broadcast echo probes"},
		{"net.ipv4.icmp_ignore_bogus_error_responses", 1, "ignores malformed ICMP error probes"},
	} {
		path := "/proc/sys/" + strings.ReplaceAll(s.key, ".", "/")
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		have, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
		if err != nil || have >= s.want {
			continue
		}
		if os.WriteFile(path, []byte(strconv.FormatUint(s.want, 10)), 0644) == nil {
			changes = append(changes, fmt.Sprintf("raised %s from %d to %d: %s", s.key, have, s.want, s.why))
		}
	}
	for _, s := range []struct {
		key string
		why string
	}{
		{"net.ipv4.tcp_slow_start_after_idle", "keeps congestion window warm across idle multiplexed/keep-alive streams"},
		{"net.ipv4.conf.all.accept_redirects", "ignores ICMP route redirect probes"},
		{"net.ipv4.conf.default.accept_redirects", "ignores ICMP route redirect probes on new interfaces"},
		{"net.ipv4.conf.all.send_redirects", "prevents leaking ICMP redirects"},
		{"net.ipv4.conf.all.accept_source_route", "rejects source-routed probe packets"},
		{"net.ipv6.conf.all.accept_redirects", "ignores IPv6 ICMP redirect probes"},
		{"net.ipv6.conf.default.accept_redirects", "ignores IPv6 ICMP redirect probes on new interfaces"},
	} {
		path := "/proc/sys/" + strings.ReplaceAll(s.key, ".", "/")
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(data)) == "0" {
			continue
		}
		if os.WriteFile(path, []byte("0"), 0644) == nil {
			changes = append(changes, fmt.Sprintf("set %s to 0: %s", s.key, s.why))
		}
	}
	if avail, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control"); err == nil &&
		strings.Contains(" "+strings.TrimSpace(string(avail))+" ", " bbr ") {
		if cur, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control"); err == nil &&
			strings.TrimSpace(string(cur)) != "bbr" {
			_ = os.WriteFile("/proc/sys/net/core/default_qdisc", []byte("fq"), 0644)
			if os.WriteFile("/proc/sys/net/ipv4/tcp_congestion_control", []byte("bbr"), 0644) == nil {
				changes = append(changes, "enabled fq + bbr congestion control for higher throughput on lossy paths")
			}
		}
	}
	change, warning := raiseBuckets(readUint, func(path string, v uint64) error {
		return os.WriteFile(path, []byte(strconv.FormatUint(v, 10)), 0644)
	})
	if change != "" {
		changes = append(changes, change)
	}
	if warning != "" {
		warnings = append(warnings, warning)
	}
	return changes, warnings
}

// enableAccounting turns on conntrack's per-connection counters, which the
// busy rule reads. Without them every connection reads zero packets.
func enableAccounting() string {
	const path = "/proc/sys/net/netfilter/nf_conntrack_acct"
	data, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(data)) == "1" {
		return ""
	}
	if os.WriteFile(path, []byte("1"), 0644) != nil {
		return ""
	}
	return "turned on net.netfilter.nf_conntrack_acct: connections that carry real traffic mark CDN and relay addresses so they are never limited"
}
