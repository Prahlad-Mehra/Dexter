//go:build linux && amd64

package seccomp

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	sysSeccomp = 317

	bpfLD   = 0x00
	bpfW    = 0x00
	bpfABS  = 0x20
	bpfJMP  = 0x05
	bpfJEQ  = 0x10
	bpfJSET = 0x40
	bpfK    = 0x00
	bpfRET  = 0x06

	seccompSetModeFilter = 1
	seccompFilterTSync   = 1
	seccompRetKill       = 0x80000000
	seccompRetErrno      = 0x00050000
	seccompRetAllow      = 0x7fff0000
	auditArchX8664       = 0xc000003e

	cloneNewMask = 0x7e020080 // all NEW* namespace flags, including time/cgroup
)

// Install applies an x86-64 allowlist to every Go runtime thread. Unknown
// calls fail with EPERM; a wrong syscall ABI kills the process.
func Install() error {
	filters := buildFilters()
	prog := syscall.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	_, _, errno := syscall.Syscall(sysSeccomp, seccompSetModeFilter, seccompFilterTSync, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("install seccomp filter: %w", errno)
	}
	return nil
}

func buildFilters() []syscall.SockFilter {
	filters := []syscall.SockFilter{
		stmt(bpfLD|bpfW|bpfABS, 4),
		jump(bpfJMP|bpfJEQ|bpfK, auditArchX8664, 1, 0),
		stmt(bpfRET|bpfK, seccompRetKill),
		stmt(bpfLD|bpfW|bpfABS, 0),
	}

	// socket/socketpair: only AF_UNIX (argument zero == 1).
	for _, nr := range []uint32{41, 53} {
		filters = append(filters,
			jump(bpfJMP|bpfJEQ|bpfK, nr, 0, 4),
			stmt(bpfLD|bpfW|bpfABS, 16),
			jump(bpfJMP|bpfJEQ|bpfK, syscall.AF_UNIX, 0, 1),
			stmt(bpfRET|bpfK, seccompRetAllow),
			stmt(bpfRET|bpfK, seccompRetErrno|uint32(syscall.EPERM)),
			stmt(bpfLD|bpfW|bpfABS, 0),
		)
	}

	// clone is allowed for processes and threads, never for new namespaces.
	filters = append(filters,
		jump(bpfJMP|bpfJEQ|bpfK, 56, 0, 4),
		stmt(bpfLD|bpfW|bpfABS, 16),
		jump(bpfJMP|bpfJSET|bpfK, cloneNewMask, 1, 0),
		stmt(bpfRET|bpfK, seccompRetAllow),
		stmt(bpfRET|bpfK, seccompRetErrno|uint32(syscall.EPERM)),
		stmt(bpfLD|bpfW|bpfABS, 0),
		jump(bpfJMP|bpfJEQ|bpfK, 435, 0, 1), // clone3: force libc fallback
		stmt(bpfRET|bpfK, seccompRetErrno|uint32(syscall.ENOSYS)),
	)

	for _, nr := range allowedSyscalls {
		filters = append(filters,
			jump(bpfJMP|bpfJEQ|bpfK, nr, 0, 1),
			stmt(bpfRET|bpfK, seccompRetAllow),
		)
	}
	filters = append(filters, stmt(bpfRET|bpfK, seccompRetErrno|uint32(syscall.EPERM)))
	return filters
}

func stmt(code uint16, k uint32) syscall.SockFilter {
	return syscall.SockFilter{Code: code, K: k}
}

func jump(code uint16, k uint32, jt, jf uint8) syscall.SockFilter {
	return syscall.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

// Linux x86-64 calls used by musl, BusyBox, GCC/binutils, ordinary native
// programs, and the PID-1 helper after policy installation. Privilege,
// namespace, host IPC, kernel-module, BPF and mount syscalls are absent.
var allowedSyscalls = []uint32{
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
	17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 32, 33, 34, 35,
	36, 37, 38, 39, 40, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52,
	54, 55, 57, 58, 59, 60, 61, 62, 63, 72, 73, 74, 75, 76, 77, 78,
	79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94,
	95, 96, 97, 98, 99, 100, 102, 104, 107, 108, 109, 110, 111, 112, 113,
	114, 115, 116, 117, 118, 119, 121, 124, 125, 127, 128, 129, 130,
	131, 132, 133, 137, 138, 140, 141, 142, 143, 144, 145, 147, 148,
	149, 150, 151, 152, 153, 154, 157, 158, 160, 162, 186, 201,
	202, 203, 204, 217, 218, 219, 220, 221, 222, 228, 229, 230, 231,
	232, 233, 234, 235, 237, 247, 257, 258, 260, 261, 262, 263, 264,
	265, 266, 267, 268, 269, 270, 271, 273, 274, 280, 281, 282, 283,
	284, 285, 286, 287, 288, 289, 290, 291, 292, 293, 294, 295, 296,
	299, 302, 306, 307, 309, 318, 319, 322, 327, 328, 332, 334, 336,
	337, 344, 345, 346, 347, 348, 349, 355, 356, 357, 358, 383, 384,
	424, 426, 434, 436, 437, 438, 439, 441, 449,
}
