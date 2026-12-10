//go:build linux

package serverstatus

import (
	"strings"
	"sync"
	"testing"
)

// Every node runs its own status task, so these calls overlap. Under -race
// this caught the unguarded CPU sample they all share.
func TestGetSystemStatusConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := GetSystemStatus()
			if err != nil {
				t.Error(err)
				return
			}
			if s.CPU < 0 || s.CPU > 100 {
				t.Errorf("CPU = %f, want 0..100", s.CPU)
			}
		}()
	}
	wg.Wait()
}

func TestComputeCPUUsageGuards(t *testing.T) {
	// Normal calculation: 25% busy (75 idle out of 100 total).
	usage, updated := computeCPUUsage(100, 200, 175, 300, 10.0)
	if !updated || usage != 25.0 {
		t.Fatalf("normal = (%f, %v), want (25.0, true)", usage, updated)
	}
	// Same jiffy (total == prevTotal): returns lastUsage, not 0%.
	usage, updated = computeCPUUsage(175, 300, 175, 300, 25.0)
	if updated || usage != 25.0 {
		t.Fatalf("same jiffy = (%f, %v), want (25.0, false)", usage, updated)
	}
	// total < prevTotal: returns lastUsage without underflow.
	usage, updated = computeCPUUsage(175, 300, 100, 200, 25.0)
	if updated || usage != 25.0 {
		t.Fatalf("total backward = (%f, %v), want (25.0, false)", usage, updated)
	}
	// idle < prevIdle: returns lastUsage without uint64 underflow.
	usage, updated = computeCPUUsage(175, 300, 170, 310, 25.0)
	if updated || usage != 25.0 {
		t.Fatalf("idle backward = (%f, %v), want (25.0, false)", usage, updated)
	}
	// idle delta > total delta: returns lastUsage instead of negative %.
	usage, updated = computeCPUUsage(175, 300, 195, 310, 25.0)
	if updated || usage != 25.0 {
		t.Fatalf("idle delta > total delta = (%f, %v), want (25.0, false)", usage, updated)
	}
}

func TestParseMeminfoUnderflowGuard(t *testing.T) {
	in := strings.NewReader("MemTotal: 1000 kB\nMemAvailable: 1200 kB\nSwapTotal: 500 kB\nSwapFree: 600 kB\n")
	mem, swap := parseMeminfo(in)
	if mem.Total != 1000*1024 || mem.Used != 0 {
		t.Fatalf("mem = %+v, want Total=%d Used=0", mem, 1000*1024)
	}
	if swap.Total != 500*1024 || swap.Used != 0 {
		t.Fatalf("swap = %+v, want Total=%d Used=0", swap, 500*1024)
	}

	ok := strings.NewReader("MemTotal: 2000 kB\nMemAvailable: 500 kB\nSwapTotal: 1000 kB\nSwapFree: 250 kB\n")
	mem, swap = parseMeminfo(ok)
	if mem.Used != 1500*1024 || swap.Used != 750*1024 {
		t.Fatalf("normal mem=%+v swap=%+v", mem, swap)
	}
}
