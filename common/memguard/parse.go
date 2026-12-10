package memguard

import (
	"bufio"
	"strconv"
	"strings"
)

// meminfoField returns a /proc/meminfo value (reported in kB) in bytes.
func meminfoField(meminfo, name string) uint64 {
	sc := bufio.NewScanner(strings.NewReader(meminfo))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, name+":") {
			continue
		}
		fields := strings.Fields(line[len(name)+1:])
		if len(fields) == 0 {
			return 0
		}
		v, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0
		}
		return v * 1024
	}
	return 0
}

// cgroupLimit parses a cgroup memory limit file: cgroup v2 memory.max holds
// "max" when unlimited; cgroup v1 memory.limit_in_bytes holds a huge number
// (about 2^63) instead. Both mean "no limit" and come back as 0.
func cgroupLimit(content string) uint64 {
	s := strings.TrimSpace(content)
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v >= 1<<60 {
		return 0
	}
	return v
}

// smaller returns the smaller non-zero value; 0 means unknown.
func smaller(a, b uint64) uint64 {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	case a < b:
		return a
	}
	return b
}

// cgroupDirFrom parses /proc/self/cgroup for the cgroup v2 directory.
func cgroupDirFrom(procCgroup string) string {
	for _, line := range strings.Split(procCgroup, "\n") {
		if strings.HasPrefix(line, "0::") {
			return "/sys/fs/cgroup" + strings.TrimPrefix(line, "0::")
		}
	}
	return ""
}

// cgroupMemoryFrom reads the cgroup memory limit and current usage from the
// same cgroup hierarchy level where a finite limit is found: the process's
// cgroup v2 directory, then the root v2 cgroup, then cgroup v1.
func cgroupMemoryFrom(read func(string) string) (limit, usage uint64) {
	if dir := cgroupDirFrom(read("/proc/self/cgroup")); dir != "" {
		if v := cgroupLimit(read(dir + "/memory.max")); v != 0 {
			return v, cgroupLimit(read(dir + "/memory.current"))
		}
	}
	if v := cgroupLimit(read("/sys/fs/cgroup/memory.max")); v != 0 {
		return v, cgroupLimit(read("/sys/fs/cgroup/memory.current"))
	}
	if v := cgroupLimit(read("/sys/fs/cgroup/memory/memory.limit_in_bytes")); v != 0 {
		return v, cgroupLimit(read("/sys/fs/cgroup/memory/memory.usage_in_bytes"))
	}
	return 0, 0
}

// availableFrom combines MemAvailable with cgroup headroom. When cgroup usage
// has reached or exceeded the limit, headroom is clamped to 1 byte so callers
// see critical pressure rather than 0 ("unknown").
func availableFrom(avail, limit, usage uint64) uint64 {
	if limit > 0 && usage > 0 {
		var headroom uint64
		if usage >= limit {
			headroom = 1
		} else {
			headroom = limit - usage
		}
		avail = smaller(avail, headroom)
	}
	return avail
}
