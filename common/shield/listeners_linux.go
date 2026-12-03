//go:build linux

package shield

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// listeners finds the sockets the internet can reach and who owns them, or
// nil when the kernel could not be asked (out of file descriptors, say): the
// caller keeps what it knew rather than call every port closed.
// V2bX's own sockets are not looked up (it holds by far the most file
// descriptors): an inode no other process holds is V2bX's.
func listeners() []listener {
	tcp, udp, err := diagSockets()
	if err != nil {
		tcp, udp = nil, nil
		read := 0
		for _, f := range []struct {
			path string
			udp  bool
		}{{"/proc/net/tcp", false}, {"/proc/net/tcp6", false}, {"/proc/net/udp", true}, {"/proc/net/udp6", true}} {
			data, err := os.ReadFile(f.path)
			if err != nil {
				continue
			}
			read++
			if f.udp {
				udp = append(udp, parseProcNet(string(data), true)...)
			} else {
				tcp = append(tcp, parseProcNet(string(data), false)...)
			}
		}
		if read == 0 {
			return nil
		}
	}
	wanted := map[uint64]bool{}
	for _, s := range append(tcp, udp...) {
		if s.inode != 0 {
			wanted[s.inode] = true
		}
	}
	owner := map[uint64]string{}
	self := strconv.Itoa(os.Getpid())
	pids, _ := filepath.Glob("/proc/[0-9]*")
	for _, dir := range pids {
		if len(owner) == len(wanted) {
			break
		}
		pid := filepath.Base(dir)
		if pid == self {
			continue
		}
		fds, err := os.ReadDir(dir + "/fd")
		if err != nil {
			continue
		}
		name := ""
		for _, fd := range fds {
			link, err := os.Readlink(dir + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode, err := strconv.ParseUint(strings.TrimSuffix(link[len("socket:["):], "]"), 10, 64)
			if err != nil || !wanted[inode] {
				continue
			}
			if name == "" {
				comm, _ := os.ReadFile(dir + "/comm")
				name = strings.TrimSpace(string(comm))
				if pid == "1" {
					name = "systemd"
				}
				if name == "" {
					name = "?"
				}
			}
			owner[inode] = name
		}
	}
	out := make([]listener, 0, len(tcp)+len(udp))
	for _, s := range tcp {
		out = append(out, listener{port: s.port, program: owner[s.inode], kernel: s.inode == 0})
	}
	for _, s := range udp {
		out = append(out, listener{udp: true, port: s.port, program: owner[s.inode], kernel: s.inode == 0})
	}
	return out
}

func sshConfigPorts() []uint16 {
	var ports []uint16
	files, _ := filepath.Glob("/etc/ssh/sshd_config.d/*.conf")
	for _, path := range append([]string{"/etc/ssh/sshd_config"}, files...) {
		if data, err := os.ReadFile(path); err == nil {
			ports = append(ports, parseSSHPorts(string(data))...)
		}
	}
	return ports
}

func ephemeralPorts() portRange {
	data, _ := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	return parseEphemeral(string(data))
}

// ufwEnabled: ufw on iptables-legacy, which nft does not show.
// ufwRules is ufw's IPv4 rules and its defaults, as files.
func ufwRules() (rules, defaults string) {
	r, _ := os.ReadFile("/etc/ufw/user.rules")
	d, _ := os.ReadFile("/etc/default/ufw")
	return string(r), string(d)
}

func ufwEnabled() bool {
	data, err := os.ReadFile("/etc/ufw/ufw.conf")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(k) == "ENABLED" && strings.EqualFold(strings.Trim(strings.TrimSpace(v), `"'`), "yes") {
			return true
		}
	}
	return false
}

// legacyTables lists the iptables-legacy tables in use ("nat", "filter"),
// whose rules nft cannot read.
func legacyTables() []string {
	var out []string
	for _, path := range []string{"/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"} {
		if data, err := os.ReadFile(path); err == nil {
			out = append(out, strings.Fields(string(data))...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
