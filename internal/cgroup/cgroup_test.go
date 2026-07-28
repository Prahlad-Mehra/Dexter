package cgroup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultSettings(t *testing.T) {
	want := map[string]string{
		"cpu.max": "100000 100000", "memory.max": "268435456",
		"memory.swap.max": "0", "memory.oom.group": "1", "pids.max": "64",
	}
	got := defaultSettings()
	for key, value := range want {
		if got[key] != value {
			t.Errorf("%s=%q, want %q", key, got[key], value)
		}
	}
}

func TestReadEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	if err := os.WriteFile(path, []byte("low 0\noom 2\noom_kill 3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readEvent(path, "oom_kill")
	if err != nil || got != 3 {
		t.Fatalf("readEvent = %d, %v", got, err)
	}
}
