package memguard

import "testing"

const sampleMeminfo = `MemTotal:        2014628 kB
MemFree:          112344 kB
MemAvailable:     743120 kB
Buffers:           61240 kB
`

func TestMeminfoField(t *testing.T) {
	if got := meminfoField(sampleMeminfo, "MemTotal"); got != 2014628*1024 {
		t.Fatalf("MemTotal = %d", got)
	}
	if got := meminfoField(sampleMeminfo, "MemAvailable"); got != 743120*1024 {
		t.Fatalf("MemAvailable = %d", got)
	}
	// "MemFree" must not match "MemFreeX" and a missing field is 0.
	if got := meminfoField(sampleMeminfo, "SwapTotal"); got != 0 {
		t.Fatalf("missing field = %d", got)
	}
	if got := meminfoField("VmRSS:\t  51200 kB\n", "VmRSS"); got != 51200*1024 {
		t.Fatalf("VmRSS = %d", got)
	}
}

func TestCgroupLimit(t *testing.T) {
	cases := map[string]uint64{
		"max\n":                 0, // cgroup v2, unlimited
		"9223372036854771712\n": 0, // cgroup v1, unlimited
		"":                      0,
		"garbage":               0,
		"1073741824\n":          1 << 30,
	}
	for in, want := range cases {
		if got := cgroupLimit(in); got != want {
			t.Errorf("cgroupLimit(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestSmaller(t *testing.T) {
	if smaller(0, 5) != 5 || smaller(5, 0) != 5 || smaller(3, 5) != 3 || smaller(0, 0) != 0 {
		t.Fatal("smaller picks wrong")
	}
}

func TestPressureOf(t *testing.T) {
	const gib = 1 << 30
	cases := []struct {
		ceiling, avail uint64
		want           Pressure
	}{
		{2 * gib, gib, PressureNone},
		{2 * gib, 150 << 20, PressureLow},     // ~7%
		{2 * gib, 80 << 20, PressureCritical}, // ~4%
		{0, 10, PressureNone},                 // ceiling unknown: never act
		{2 * gib, 0, PressureNone},            // availability unknown
	}
	for _, c := range cases {
		if got := pressureOf(c.ceiling, c.avail); got != c.want {
			t.Errorf("pressureOf(%d, %d) = %d, want %d", c.ceiling, c.avail, got, c.want)
		}
	}
}

func TestCgroupMemoryFrom(t *testing.T) {
	// Child cgroup v2 has no limit ("max"), root cgroup v2 has finite limit:
	// both limit and usage must come from /sys/fs/cgroup, not child usage.
	files := map[string]string{
		"/proc/self/cgroup": "0::/system.slice/v2bx.service\n",
		"/sys/fs/cgroup/system.slice/v2bx.service/memory.max":     "max\n",
		"/sys/fs/cgroup/system.slice/v2bx.service/memory.current": "104857600\n",
		"/sys/fs/cgroup/memory.max":                               "536870912\n",
		"/sys/fs/cgroup/memory.current":                           "419430400\n",
	}
	lim, used := cgroupMemoryFrom(func(p string) string { return files[p] })
	if lim != 536870912 || used != 419430400 {
		t.Fatalf("root v2 fallback = (%d, %d), want (536870912, 419430400)", lim, used)
	}

	// Child cgroup v2 has a finite limit: both come from child dir.
	files["/sys/fs/cgroup/system.slice/v2bx.service/memory.max"] = "268435456\n"
	lim, used = cgroupMemoryFrom(func(p string) string { return files[p] })
	if lim != 268435456 || used != 104857600 {
		t.Fatalf("child v2 = (%d, %d), want (268435456, 104857600)", lim, used)
	}

	// Cgroup v1 fallback.
	v1 := map[string]string{
		"/sys/fs/cgroup/memory/memory.limit_in_bytes": "1073741824\n",
		"/sys/fs/cgroup/memory/memory.usage_in_bytes": "900000000\n",
	}
	lim, used = cgroupMemoryFrom(func(p string) string { return v1[p] })
	if lim != 1073741824 || used != 900000000 {
		t.Fatalf("v1 = (%d, %d), want (1073741824, 900000000)", lim, used)
	}
}

func TestAvailableFrom(t *testing.T) {
	const gib = 1 << 30
	// Tighter cgroup headroom wins over host MemAvailable.
	if got := availableFrom(500<<20, gib, 900<<20); got != (gib - 900<<20) {
		t.Fatalf("headroom = %d, want %d", got, gib-900<<20)
	}
	// When cgroup usage >= limit, headroom clamps to 1 byte (triggers PressureCritical, not 0=unknown).
	for _, used := range []uint64{gib, gib + 4096} {
		got := availableFrom(500<<20, gib, used)
		if got != 1 {
			t.Fatalf("used=%d: available = %d, want 1", used, got)
		}
		if p := pressureOf(gib, got); p != PressureCritical {
			t.Fatalf("used=%d: pressure = %d, want PressureCritical", used, p)
		}
	}
	// Unknown cgroup usage leaves MemAvailable unchanged.
	if got := availableFrom(500<<20, gib, 0); got != 500<<20 {
		t.Fatalf("unknown usage = %d, want %d", got, 500<<20)
	}
}
