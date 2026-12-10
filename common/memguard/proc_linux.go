package memguard

import "os"

func readFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// cgroupDir finds this process's cgroup v2 directory, if any.
func cgroupDir() string {
	return cgroupDirFrom(readFile("/proc/self/cgroup"))
}

// cgroupMemory returns the cgroup memory limit and usage from the same cgroup
// directory where a finite limit is set.
func cgroupMemory() (limit, usage uint64) {
	return cgroupMemoryFrom(readFile)
}

// ceilingBytes is the RAM this process can actually have: the cgroup limit if
// one is set (a container, or a systemd MemoryMax=), otherwise the machine's.
func ceilingBytes() uint64 {
	max, _ := cgroupMemory()
	return smaller(max, meminfoField(readFile("/proc/meminfo"), "MemTotal"))
}

// availableBytes is what can still be allocated: the kernel's MemAvailable,
// or the cgroup's headroom when that is tighter.
func availableBytes() uint64 {
	avail := meminfoField(readFile("/proc/meminfo"), "MemAvailable")
	max, used := cgroupMemory()
	return availableFrom(avail, max, used)
}

func rssBytes() uint64 {
	return meminfoField(readFile("/proc/self/status"), "VmRSS")
}

func openFiles() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	return len(entries)
}
