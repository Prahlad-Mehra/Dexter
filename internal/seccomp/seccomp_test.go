//go:build linux && amd64

package seccomp

import (
	"syscall"
	"testing"
)

func TestFilterIsDenyByDefault(t *testing.T) {
	filters := buildFilters()
	if len(filters) < 100 {
		t.Fatalf("filter unexpectedly small: %d", len(filters))
	}
	last := filters[len(filters)-1]
	want := uint32(seccompRetErrno | uint32(syscall.EPERM))
	if last.Code != bpfRET|bpfK || last.K != want {
		t.Fatalf("default action = code %#x value %#x", last.Code, last.K)
	}
}

func TestPrivilegeSyscallsAreNotAllowed(t *testing.T) {
	forbidden := map[uint32]string{
		101: "ptrace", 155: "pivot_root", 165: "mount", 166: "umount2",
		169: "reboot", 175: "init_module", 176: "delete_module", 246: "kexec_load",
		272: "unshare", 298: "perf_event_open", 308: "setns", 313: "finit_module",
		321: "bpf", 323: "userfaultfd",
	}
	for _, nr := range allowedSyscalls {
		if name, exists := forbidden[nr]; exists {
			t.Errorf("forbidden syscall %s (%d) is allowed", name, nr)
		}
	}
}
