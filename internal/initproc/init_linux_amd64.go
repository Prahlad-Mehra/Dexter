//go:build linux && amd64

package initproc

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"

	"github.com/Prahlad-Mehra/Dexter/internal/protocol"
	"github.com/Prahlad-Mehra/Dexter/internal/seccomp"
)

const (
	configFD = 3
	statusFD = 4

	prCapBSetDrop        = 24
	prSetSecureBits      = 28
	prSetNoNewPrivs      = 38
	prCapAmbient         = 47
	prCapAmbientClearAll = 4

	secureNoRoot              = 1 << 0
	secureNoRootLocked        = 1 << 1
	secureNoSetUIDFixup       = 1 << 2
	secureNoSetUIDFixupLocked = 1 << 3

	linuxCapVersion3 = 0x20080522
	rlimitMemlock    = 8

	sysMountSetattr   = 442
	atRecursive       = 0x8000
	mountAttrReadonly = 0x00000001
	mountAttrNosuid   = 0x00000002
	mountAttrNodev    = 0x00000004
)

type capHeader struct {
	Version uint32
	PID     int32
}

type capData struct {
	Effective   uint32
	Permitted   uint32
	Inheritable uint32
}

type mountAttr struct {
	AttrSet     uint64
	AttrClear   uint64
	Propagation uint64
	UsernsFD    uint64
}

// Main configures the already-namespaced process and acts as PID 1.
func Main() int {
	status := os.NewFile(statusFD, "status")
	if status == nil {
		return 125
	}
	fail := func(err error) int {
		_ = json.NewEncoder(status).Encode(protocol.ChildStatus{State: protocol.StateError, Error: err.Error()})
		_ = status.Close()
		return 125
	}

	configFile := os.NewFile(configFD, "config")
	if configFile == nil {
		return fail(errors.New("configuration pipe is unavailable"))
	}
	var cfg protocol.ChildConfig
	dec := json.NewDecoder(io.LimitReader(configFile, 128<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return fail(fmt.Errorf("decode child configuration: %w", err))
	}
	_ = configFile.Close()
	if err := validateConfig(cfg); err != nil {
		return fail(err)
	}

	if err := setupFilesystem(cfg); err != nil {
		return fail(err)
	}
	if err := applyRlimits(); err != nil {
		return fail(err)
	}
	if err := dropPrivileges(); err != nil {
		return fail(err)
	}
	if err := seccomp.Install(); err != nil {
		return fail(err)
	}

	cmd := exec.Command(cfg.Command, cfg.Args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "HOME=/tmp", "LANG=C.UTF-8"}
	cmd.Dir = "/work"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return fail(fmt.Errorf("start payload: %w (root: %s; bin: %s; command: %s; cwd: %s)", err, pathInfo("/"), pathInfo("/bin"), pathInfo(cfg.Command), pathInfo("/work")))
	}
	if err := json.NewEncoder(status).Encode(protocol.ChildStatus{State: protocol.StateReady}); err != nil {
		_ = cmd.Process.Kill()
		return 125
	}
	_ = status.Close()

	return reap(cmd.Process.Pid)
}

func validateConfig(cfg protocol.ChildConfig) error {
	for name, value := range map[string]string{
		"sandbox id":        cfg.SandboxID,
		"rootfs":            cfg.RootFS,
		"runtime directory": cfg.Runtime,
		"command":           cfg.Command,
	} {
		if value == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	if !filepath.IsAbs(cfg.RootFS) || !filepath.IsAbs(cfg.Runtime) || !filepath.IsAbs(cfg.Command) {
		return errors.New("rootfs, runtime, and command must be absolute")
	}
	return nil
}

func setupFilesystem(cfg protocol.ChildConfig) error {
	if err := syscall.Sethostname([]byte("dexter-" + shortID(cfg.SandboxID))); err != nil {
		return fmt.Errorf("set hostname: %w", err)
	}
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	if err := syscall.Mount("tmpfs", cfg.Runtime, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=64m,nr_inodes=16384,mode=0700"); err != nil {
		return fmt.Errorf("mount writable tmpfs: %w", err)
	}

	lower := filepath.Join(cfg.Runtime, "lower")
	upper := filepath.Join(cfg.Runtime, "upper")
	work := filepath.Join(cfg.Runtime, "work")
	merged := filepath.Join(cfg.Runtime, "merged")
	for _, dir := range []string{lower, upper, work} {
		if err := os.Mkdir(dir, 0700); err != nil {
			return fmt.Errorf("create overlay directory: %w", err)
		}
	}
	if err := os.Mkdir(merged, 0755); err != nil {
		return fmt.Errorf("create overlay mountpoint: %w", err)
	}
	if err := syscall.Mount(cfg.RootFS, lower, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind rootfs lower layer: %w", err)
	}
	if err := makeMountReadonly(lower); err != nil {
		return fmt.Errorf("make rootfs lower layer read-only: %w", err)
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,userxattr", lower, upper, work)
	if err := syscall.Mount("overlay", merged, "overlay", syscall.MS_NOSUID|syscall.MS_NODEV, opts); err != nil {
		return fmt.Errorf("mount overlay root: %w", err)
	}

	for _, dir := range []string{"proc", "dev", "dev/shm", "work", "tmp", ".oldroot"} {
		path := filepath.Join(merged, dir)
		if err := os.MkdirAll(path, 0755); err != nil {
			return fmt.Errorf("prepare root directory %s: %w", dir, err)
		}
	}
	if err := os.Chmod(filepath.Join(merged, "tmp"), 01777); err != nil {
		return fmt.Errorf("configure /tmp: %w", err)
	}
	if err := os.Chmod(filepath.Join(merged, "work"), 01777); err != nil {
		return fmt.Errorf("configure /work: %w", err)
	}
	for _, device := range []string{"null", "zero", "random", "urandom"} {
		target := filepath.Join(merged, "dev", device)
		f, err := os.OpenFile(target, os.O_CREATE, 0600)
		if err != nil {
			return fmt.Errorf("create /dev/%s target: %w", device, err)
		}
		_ = f.Close()
		if err := syscall.Mount("/dev/"+device, target, "", syscall.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind /dev/%s: %w", device, err)
		}
	}

	if err := syscall.PivotRoot(merged, filepath.Join(merged, ".oldroot")); err != nil {
		return fmt.Errorf("pivot root: %w", err)
	}
	if err := os.Chdir("/"); err != nil {
		return fmt.Errorf("chdir new root: %w", err)
	}
	if err := os.Chmod("/", 0755); err != nil {
		return fmt.Errorf("configure new root permissions: %w", err)
	}
	if err := syscall.Unmount("/.oldroot", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("detach old root: %w", err)
	}
	if err := os.Remove("/.oldroot"); err != nil {
		return fmt.Errorf("remove old root mountpoint: %w", err)
	}
	if err := syscall.Mount("proc", "/proc", "proc", syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount proc: %w", err)
	}
	if err := syscall.Mount("tmpfs", "/dev/shm", "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "size=16m,mode=1777"); err != nil {
		return fmt.Errorf("mount /dev/shm: %w", err)
	}
	return nil
}

func applyRlimits() error {
	limits := []struct {
		resource int
		value    uint64
	}{
		{syscall.RLIMIT_NOFILE, 256},
		{syscall.RLIMIT_FSIZE, 64 << 20},
		{syscall.RLIMIT_CORE, 0},
		{rlimitMemlock, 0},
	}
	for _, limit := range limits {
		r := &syscall.Rlimit{Cur: limit.value, Max: limit.value}
		if err := syscall.Setrlimit(limit.resource, r); err != nil {
			return fmt.Errorf("set rlimit %d: %w", limit.resource, err)
		}
	}
	return nil
}

func dropPrivileges() error {
	bits := secureNoRoot | secureNoRootLocked | secureNoSetUIDFixup | secureNoSetUIDFixupLocked
	if err := prctl(prSetSecureBits, uintptr(bits), 0, 0, 0); err != nil {
		return fmt.Errorf("lock securebits: %w", err)
	}
	lastCap := 63
	if b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap"); err == nil {
		if n, err := strconv.Atoi(stringTrimSpace(b)); err == nil {
			lastCap = n
		}
	}
	for cap := 0; cap <= lastCap; cap++ {
		if err := prctl(prCapBSetDrop, uintptr(cap), 0, 0, 0); err != nil && err != syscall.EINVAL {
			return fmt.Errorf("drop capability %d from bounding set: %w", cap, err)
		}
	}
	_ = prctl(prCapAmbient, prCapAmbientClearAll, 0, 0, 0)
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("clear supplementary groups: %w", err)
	}
	if err := syscall.Setresgid(65534, 65534, 65534); err != nil {
		return fmt.Errorf("set sandbox gid: %w", err)
	}
	if err := syscall.Setresuid(65534, 65534, 65534); err != nil {
		return fmt.Errorf("set sandbox uid: %w", err)
	}
	header := capHeader{Version: linuxCapVersion3}
	data := [2]capData{}
	_, _, errno := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0)
	if errno != 0 {
		return fmt.Errorf("clear capability sets: %w", errno)
	}
	if err := prctl(prSetNoNewPrivs, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	return nil
}

func prctl(option, arg2, arg3, arg4, arg5 uintptr) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, option, arg2, arg3, arg4, arg5, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func makeMountReadonly(path string) error {
	ptr, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	attr := mountAttr{AttrSet: mountAttrReadonly | mountAttrNosuid | mountAttrNodev}
	dirfd := -100 // AT_FDCWD
	_, _, errno := syscall.Syscall6(
		sysMountSetattr,
		uintptr(dirfd),
		uintptr(unsafe.Pointer(ptr)),
		atRecursive,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func reap(payloadPID int) int {
	exitCode := 125
	for {
		var status syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &status, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			break
		}
		if pid != payloadPID {
			continue
		}
		if status.Exited() {
			exitCode = status.ExitStatus()
		} else if status.Signaled() {
			exitCode = 128 + int(status.Signal())
		}
		// Reap any already-dead adopted descendants without blocking.
		for {
			pid, _ = syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
			if pid <= 0 {
				break
			}
		}
		return exitCode
	}
	return exitCode
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func stringTrimSpace(b []byte) string {
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\n' || b[start] == '\t' || b[start] == '\r') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\n' || b[end-1] == '\t' || b[end-1] == '\r') {
		end--
	}
	return string(b[start:end])
}

func pathInfo(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return err.Error()
	}
	uid, gid := uint32(0), uint32(0)
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		uid, gid = st.Uid, st.Gid
	}
	return fmt.Sprintf("mode=%s uid=%d gid=%d", info.Mode(), uid, gid)
}
