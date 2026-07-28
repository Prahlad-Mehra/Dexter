//go:build linux && amd64

package runner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Prahlad-Mehra/Dexter/internal/cgroup"
	"github.com/Prahlad-Mehra/Dexter/internal/protocol"
)

const (
	MaxInputBytes  = 1 << 20
	MaxOutputBytes = 1 << 20
	MaxArgs        = 256
	MaxArgBytes    = 64 << 10

	setupTimeout = 3 * time.Second
	runTimeout   = 5 * time.Second

	cloneNewTime       = uintptr(0x00000080)
	cloneNewCgroup     = uintptr(0x02000000)
	sysPidfdSendSignal = 424
)

type Request struct {
	Image   string   `json:"image"`
	Command string   `json:"command"`
	Args    []string `json:"args,omitempty"`
	Input   string   `json:"input,omitempty"`
}

type Result struct {
	SandboxID       string `json:"sandbox_id"`
	ExitCode        int    `json:"exit_code"`
	Signal          string `json:"signal,omitempty"`
	Reason          string `json:"reason"`
	TimedOut        bool   `json:"timed_out"`
	DurationMS      int64  `json:"duration_ms"`
	Output          string `json:"output"`
	OutputTruncated bool   `json:"output_truncated"`
}

type Options struct {
	Images      map[string]string
	RuntimeRoot string
	InitPath    string
}

type Runner struct {
	images      map[string]string
	runtimeRoot string
	initPath    string
	cgroups     *cgroup.Manager
	subuid      uint32
	subgid      uint32
	uid         int
	gid         int
}

func NewRunner(opts Options) (*Runner, error) {
	if len(opts.Images) == 0 {
		return nil, errors.New("at least one trusted image is required")
	}
	if opts.RuntimeRoot == "" || opts.InitPath == "" {
		return nil, errors.New("runtime root and init path are required")
	}
	runtimeRoot, err := filepath.Abs(opts.RuntimeRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve runtime root: %w", err)
	}
	if err := secureRuntimeRoot(runtimeRoot); err != nil {
		return nil, err
	}
	initPath, err := filepath.Abs(opts.InitPath)
	if err != nil {
		return nil, fmt.Errorf("resolve init path: %w", err)
	}
	if info, err := os.Stat(initPath); err != nil || info.IsDir() || info.Mode()&0111 == 0 {
		return nil, fmt.Errorf("sandbox init is not executable: %s", initPath)
	}

	images := make(map[string]string, len(opts.Images))
	for name, path := range opts.Images {
		if name == "" || strings.ContainsAny(name, "/\\") {
			return nil, fmt.Errorf("invalid image name %q", name)
		}
		resolved, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("resolve image %s: %w", name, err)
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("image %s is not a directory", name)
		}
		images[name] = resolved
	}

	uid, gid := os.Getuid(), os.Getgid()
	account, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("resolve current account: %w", err)
	}
	subuid, err := findSubID("/etc/subuid", account.Username, uid)
	if err != nil {
		return nil, err
	}
	subgid, err := findSubID("/etc/subgid", account.Username, gid)
	if err != nil {
		return nil, err
	}
	for _, helper := range []string{"newuidmap", "newgidmap"} {
		if _, err := exec.LookPath(helper); err != nil {
			return nil, fmt.Errorf("%s is required", helper)
		}
	}
	manager, err := cgroup.NewManager()
	if err != nil {
		return nil, err
	}
	return &Runner{
		images: images, runtimeRoot: runtimeRoot, initPath: initPath,
		cgroups: manager, subuid: subuid, subgid: subgid, uid: uid, gid: gid,
	}, nil
}

func ValidateRequest(req Request, images map[string]string) error {
	if req.Image == "" {
		req.Image = "alpine"
	}
	if _, ok := images[req.Image]; !ok {
		return fmt.Errorf("unsupported image %q", req.Image)
	}
	if req.Command == "" || !filepath.IsAbs(req.Command) || filepath.Clean(req.Command) != req.Command {
		return errors.New("command must be a clean absolute path")
	}
	if len(req.Args) > MaxArgs {
		return fmt.Errorf("at most %d arguments are allowed", MaxArgs)
	}
	total := len(req.Command)
	for _, arg := range req.Args {
		if strings.IndexByte(arg, 0) >= 0 {
			return errors.New("arguments may not contain NUL bytes")
		}
		total += len(arg)
	}
	if total > MaxArgBytes {
		return fmt.Errorf("command and arguments exceed %d bytes", MaxArgBytes)
	}
	if len(req.Input) > MaxInputBytes {
		return fmt.Errorf("input exceeds %d bytes", MaxInputBytes)
	}
	return nil
}

func (r *Runner) Run(ctx context.Context, req Request) (result Result, retErr error) {
	if req.Image == "" {
		req.Image = "alpine"
	}
	if err := ValidateRequest(req, r.images); err != nil {
		return Result{}, err
	}
	id, err := randomID()
	if err != nil {
		return Result{}, err
	}
	result = Result{SandboxID: id, ExitCode: -1, Reason: "setup_error"}
	runtimeDir := filepath.Join(r.runtimeRoot, id)
	if err := os.Mkdir(runtimeDir, 0700); err != nil {
		return result, fmt.Errorf("create sandbox runtime directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(runtimeDir); retErr == nil && err != nil {
			retErr = fmt.Errorf("remove runtime directory: %w", err)
		}
	}()

	group, err := r.cgroups.Create(id)
	if err != nil {
		return result, err
	}
	defer func() {
		if err := group.Cleanup(); retErr == nil && err != nil {
			retErr = fmt.Errorf("remove sandbox cgroup: %w", err)
		}
	}()

	configR, configW, err := os.Pipe()
	if err != nil {
		return result, err
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		_ = configR.Close()
		_ = configW.Close()
		return result, err
	}
	outputR, outputW, err := os.Pipe()
	if err != nil {
		_ = configR.Close()
		_ = configW.Close()
		_ = statusR.Close()
		_ = statusW.Close()
		return result, err
	}
	mappedR, mappedW, err := os.Pipe()
	if err != nil {
		_ = configR.Close()
		_ = configW.Close()
		_ = statusR.Close()
		_ = statusW.Close()
		_ = outputR.Close()
		_ = outputW.Close()
		return result, err
	}
	defer configW.Close()
	defer statusR.Close()
	defer outputR.Close()
	defer mappedW.Close()

	var pidfd int = -1
	cmd := exec.Command(r.initPath)
	cmd.Stdin = bytes.NewReader([]byte(req.Input))
	cmd.Stdout = outputW
	cmd.Stderr = outputW
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{configR, statusW, mappedR}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID |
			syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNET |
			cloneNewCgroup | cloneNewTime,
		Pdeathsig:   syscall.SIGKILL,
		UseCgroupFD: true,
		CgroupFD:    int(group.Dir.Fd()),
		PidFD:       &pidfd,
	}
	if err := cmd.Start(); err != nil {
		closeChildFiles(configR, statusW, outputW, mappedR)
		return result, fmt.Errorf("start sandbox init: %w", err)
	}
	if pidfd >= 0 {
		defer syscall.Close(pidfd)
	}
	closeChildFiles(configR, statusW, outputW, mappedR)

	var captured cappedBuffer
	outputDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(&captured, outputR)
		close(outputDone)
	}()

	abort := func() {
		_ = group.Kill()
		if pidfd >= 0 {
			_ = pidfdKill(pidfd)
		}
		_ = cmd.Process.Kill()
	}
	if err := r.writeMappings(cmd.Process.Pid); err != nil {
		abort()
		_ = cmd.Wait()
		<-outputDone
		return result, err
	}
	if _, err := mappedW.Write([]byte{1}); err != nil {
		abort()
		_ = cmd.Wait()
		<-outputDone
		return result, fmt.Errorf("release mapped sandbox init: %w", err)
	}
	_ = mappedW.Close()
	cfg := protocol.ChildConfig{
		SandboxID: id, RootFS: r.images[req.Image], Runtime: runtimeDir,
		Command: req.Command, Args: req.Args,
	}
	if err := json.NewEncoder(configW).Encode(cfg); err != nil {
		abort()
		_ = cmd.Wait()
		<-outputDone
		return result, fmt.Errorf("send child configuration: %w", err)
	}
	_ = configW.Close()

	statusCh := make(chan protocol.ChildStatus, 1)
	go func() {
		var status protocol.ChildStatus
		err := json.NewDecoder(io.LimitReader(statusR, 64<<10)).Decode(&status)
		if err != nil {
			status = protocol.ChildStatus{State: protocol.StateError, Error: err.Error()}
		}
		statusCh <- status
	}()
	setupTimer := time.NewTimer(setupTimeout)
	var status protocol.ChildStatus
	select {
	case status = <-statusCh:
		if !setupTimer.Stop() {
			<-setupTimer.C
		}
	case <-setupTimer.C:
		abort()
		_ = cmd.Wait()
		<-outputDone
		return result, errors.New("sandbox setup exceeded three seconds")
	case <-ctx.Done():
		abort()
		_ = cmd.Wait()
		<-outputDone
		result.Reason = "canceled"
		return result, ctx.Err()
	}
	if status.State != protocol.StateReady {
		abort()
		_ = cmd.Wait()
		<-outputDone
		if status.Error == "" {
			status.Error = "sandbox init exited before readiness"
		}
		return result, errors.New(status.Error)
	}

	started := time.Now()
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	timer := time.NewTimer(runTimeout)
	var waitErr error
	select {
	case waitErr = <-waitCh:
		if !timer.Stop() {
			<-timer.C
		}
		result.Reason = "exited"
	case <-timer.C:
		result.TimedOut = true
		result.Reason = "timeout"
		abort()
		waitErr = <-waitCh
	case <-ctx.Done():
		result.Reason = "canceled"
		abort()
		waitErr = <-waitCh
	}
	result.DurationMS = time.Since(started).Milliseconds()
	<-outputDone
	result.Output = captured.String()
	result.OutputTruncated = captured.Truncated()

	if group.OOMKilled() {
		result.Reason = "oom"
	}
	if state := cmd.ProcessState; state != nil {
		if ws, ok := state.Sys().(syscall.WaitStatus); ok {
			if ws.Exited() {
				result.ExitCode = ws.ExitStatus()
				if !result.TimedOut && result.Reason != "oom" && result.ExitCode >= 129 && result.ExitCode <= 192 {
					result.Signal = syscall.Signal(result.ExitCode - 128).String()
					result.Reason = "signal"
				}
			} else if ws.Signaled() {
				result.Signal = ws.Signal().String()
				if !result.TimedOut && result.Reason != "oom" && result.Reason != "canceled" {
					result.Reason = "signal"
				}
			}
		}
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			return result, waitErr
		}
	}
	return result, nil
}

func (r *Runner) writeMappings(pid int) error {
	uidArgs := []string{strconv.Itoa(pid), "0", strconv.Itoa(r.uid), "1", "1", strconv.FormatUint(uint64(r.subuid), 10), "65535"}
	if out, err := exec.Command("newuidmap", uidArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("configure user namespace uid map: %w: %s", err, strings.TrimSpace(string(out)))
	}
	gidArgs := []string{strconv.Itoa(pid), "0", strconv.Itoa(r.gid), "1", "1", strconv.FormatUint(uint64(r.subgid), 10), "65535"}
	if out, err := exec.Command("newgidmap", gidArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("configure user namespace gid map: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type cappedBuffer struct {
	buf       bytes.Buffer
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := MaxOutputBytes - b.buf.Len()
	if remaining > 0 {
		if remaining > len(p) {
			remaining = len(p)
		}
		_, _ = b.buf.Write(p[:remaining])
	}
	if remaining < len(p) {
		b.truncated = true
	}
	return n, nil
}

func (b *cappedBuffer) String() string  { return b.buf.String() }
func (b *cappedBuffer) Truncated() bool { return b.truncated }

func findSubID(path, username string, id int) (uint32, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	keys := map[string]bool{username: true, strconv.Itoa(id): true}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), ":")
		if len(parts) != 3 || !keys[parts[0]] {
			continue
		}
		start, err1 := strconv.ParseUint(parts[1], 10, 32)
		count, err2 := strconv.ParseUint(parts[2], 10, 32)
		if err1 == nil && err2 == nil && count >= 65535 {
			return uint32(start), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("%s must delegate at least 65535 IDs to %s", path, username)
}

func secureRuntimeRoot(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("create runtime root: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("runtime root must be a real directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Getuid() {
		return errors.New("runtime root must be owned by the current user")
	}
	if info.Mode().Perm()&0077 != 0 {
		if err := os.Chmod(path, 0700); err != nil {
			return fmt.Errorf("secure runtime root: %w", err)
		}
	}
	return nil
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	s := hex.EncodeToString(b)
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32], nil
}

func closeChildFiles(files ...*os.File) {
	for _, file := range files {
		_ = file.Close()
	}
}

func pidfdKill(fd int) error {
	_, _, errno := syscall.Syscall6(sysPidfdSendSignal, uintptr(fd), uintptr(syscall.SIGKILL), 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
