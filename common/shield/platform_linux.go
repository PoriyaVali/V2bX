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
	if ceiling > 0 {
		conntrack = min(max(ceiling/32/320, 65536), 2097152)
	}
	for _, s := range []struct {
		key  string
		want uint64
		why  string
	}{
		{"net.ipv4.tcp_syncookies", 1, "answers a SYN flood without filling the backlog"},
		{"net.ipv4.tcp_max_syn_backlog", 8192, "room for half-open connections under a SYN flood"},
		{"net.core.somaxconn", 8192, "room for connections waiting to be accepted"},
		{"net.netfilter.nf_conntrack_max", conntrack, "a connection table a flood cannot fill quickly"},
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
