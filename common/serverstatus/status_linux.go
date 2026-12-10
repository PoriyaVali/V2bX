//go:build linux

package serverstatus

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The previous /proc/stat sample, shared by every node's status task. cpuMu
// serialises them: each node reports on its own goroutine, and these were
// read and written with no lock at all.
var (
	cpuMu               sync.Mutex
	lastIdle, lastTotal uint64
	lastUsage           float64
)

func GetSystemStatus() (*SystemStatus, error) {
	cpu, _ := getCPU()
	mem, swap, _ := getMem()
	disk, _ := getDisk("/")
	return &SystemStatus{CPU: cpu, Mem: mem, Swap: swap, Disk: disk}, nil
}

func computeCPUUsage(prevIdle, prevTotal, idle, total uint64, prevUsage float64) (usage float64, updated bool) {
	if total <= prevTotal || idle < prevIdle {
		return prevUsage, false
	}
	deltaTotal := total - prevTotal
	deltaIdle := idle - prevIdle
	if deltaIdle > deltaTotal {
		return prevUsage, false
	}
	return (1.0 - float64(deltaIdle)/float64(deltaTotal)) * 100.0, true
}

func getCPU() (float64, error) {
	read := func() (idle, total uint64, err error) {
		f, err := os.Open("/proc/stat")
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Scan()
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			return 0, 0, errors.New("unexpected /proc/stat format")
		}
		for i, v := range fields[1:] {
			n, _ := strconv.ParseUint(v, 10, 64)
			total += n
			if i == 3 {
				idle = n
			}
		}
		return
	}

	cpuMu.Lock()
	defer cpuMu.Unlock()
	if lastTotal == 0 {
		lastIdle, lastTotal, _ = read()
		time.Sleep(200 * time.Millisecond)
	}
	idle, total, err := read()
	if err != nil {
		return 0, err
	}
	usage, updated := computeCPUUsage(lastIdle, lastTotal, idle, total, lastUsage)
	if updated {
		lastIdle, lastTotal, lastUsage = idle, total, usage
	}
	return usage, nil
}

func subSat(total, avail uint64) uint64 {
	if avail >= total {
		return 0
	}
	return total - avail
}

func parseMeminfo(r io.Reader) (mem, swap MemStat) {
	m := make(map[string]uint64)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(fields[1], 10, 64)
		m[strings.TrimSuffix(fields[0], ":")] = v * 1024
	}
	mem = MemStat{Total: m["MemTotal"], Used: subSat(m["MemTotal"], m["MemAvailable"])}
	swap = MemStat{Total: m["SwapTotal"], Used: subSat(m["SwapTotal"], m["SwapFree"])}
	return
}

func getMem() (mem, swap MemStat, err error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return
	}
	defer f.Close()
	mem, swap = parseMeminfo(f)
	return
}

func getDisk(path string) (DiskStat, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return DiskStat{}, err
	}
	total := st.Blocks * uint64(st.Bsize)
	free := st.Bfree * uint64(st.Bsize)
	return DiskStat{Total: total, Used: total - free}, nil
}
