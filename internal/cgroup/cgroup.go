//go:build linux

package cgroup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const cgroup2SuperMagic = 0x63677270

type Manager struct {
	root string
}

type Group struct {
	Path     string
	Dir      *os.File
	oomKills uint64
}

// NewManager claims the dedicated delegated cgroup containing the caller.
// It refuses to operate in a cgroup shared with another process.
func NewManager() (*Manager, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/sys/fs/cgroup", &st); err != nil || uint64(st.Type) != cgroup2SuperMagic {
		return nil, errors.New("cgroup v2 is required")
	}
	rel, err := currentPath()
	if err != nil {
		return nil, err
	}
	current := filepath.Join("/sys/fs/cgroup", filepath.Clean("/"+rel))
	if filepath.Base(current) == ".dexter-manager" {
		return &Manager{root: filepath.Dir(current)}, nil
	}

	procs, err := readPIDs(filepath.Join(current, "cgroup.procs"))
	if err != nil {
		return nil, fmt.Errorf("read delegated cgroup: %w", err)
	}
	if len(procs) != 1 || procs[0] != os.Getpid() {
		return nil, errors.New("Dexter requires a dedicated delegated cgroup")
	}
	controllers, err := os.ReadFile(filepath.Join(current, "cgroup.controllers"))
	if err != nil {
		return nil, fmt.Errorf("read cgroup controllers: %w", err)
	}
	for _, required := range []string{"cpu", "memory", "pids"} {
		if !containsWord(string(controllers), required) {
			return nil, fmt.Errorf("delegated cgroup lacks %s controller", required)
		}
	}

	manager := filepath.Join(current, ".dexter-manager")
	if err := os.Mkdir(manager, 0700); err != nil && !os.IsExist(err) {
		return nil, fmt.Errorf("create manager cgroup: %w", err)
	}
	if err := writeFile(filepath.Join(manager, "cgroup.procs"), strconv.Itoa(os.Getpid())); err != nil {
		return nil, fmt.Errorf("move supervisor into manager cgroup: %w", err)
	}
	if err := writeFile(filepath.Join(current, "cgroup.subtree_control"), "+cpu +memory +pids"); err != nil {
		return nil, fmt.Errorf("enable delegated controllers: %w", err)
	}
	return &Manager{root: current}, nil
}

func (m *Manager) Create(id string) (*Group, error) {
	if id == "" || strings.ContainsAny(id, "/\\") {
		return nil, errors.New("invalid cgroup id")
	}
	path := filepath.Join(m.root, "dexter-"+id)
	if err := os.Mkdir(path, 0700); err != nil {
		return nil, fmt.Errorf("create sandbox cgroup: %w", err)
	}
	g := &Group{Path: path}
	fail := func(err error) (*Group, error) {
		_ = os.Remove(path)
		return nil, err
	}
	settings := defaultSettings()
	for name, value := range settings {
		if err := writeFile(filepath.Join(path, name), value); err != nil {
			return fail(fmt.Errorf("configure %s: %w", name, err))
		}
	}
	g.oomKills, _ = readEvent(filepath.Join(path, "memory.events"), "oom_kill")
	dir, err := os.Open(path)
	if err != nil {
		return fail(fmt.Errorf("open sandbox cgroup: %w", err))
	}
	g.Dir = dir
	return g, nil
}

func defaultSettings() map[string]string {
	return map[string]string{
		"cpu.max":          "100000 100000",
		"memory.max":       "268435456",
		"memory.swap.max":  "0",
		"memory.oom.group": "1",
		"pids.max":         "64",
	}
}

func (g *Group) Kill() error {
	err := writeFile(filepath.Join(g.Path, "cgroup.kill"), "1")
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (g *Group) OOMKilled() bool {
	n, err := readEvent(filepath.Join(g.Path, "memory.events"), "oom_kill")
	return err == nil && n > g.oomKills
}

func (g *Group) Cleanup() error {
	if g.Dir != nil {
		_ = g.Dir.Close()
	}
	deadline := time.Now().Add(time.Second)
	for {
		err := os.Remove(g.Path)
		if err == nil || os.IsNotExist(err) {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func currentPath() (string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimPrefix(line, "0::"), nil
		}
	}
	return "", errors.New("current cgroup v2 path not found")
}

func readPIDs(path string) ([]int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, field := range strings.Fields(string(b)) {
		pid, err := strconv.Atoi(field)
		if err != nil {
			return nil, err
		}
		out = append(out, pid)
	}
	return out, nil
}

func readEvent(path, key string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(b))
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == key {
			return strconv.ParseUint(fields[i+1], 10, 64)
		}
	}
	return 0, fmt.Errorf("event %q not found", key)
}

func writeFile(path, value string) error {
	return os.WriteFile(path, []byte(value), 0600)
}

func containsWord(s, word string) bool {
	for _, field := range strings.Fields(s) {
		if field == word {
			return true
		}
	}
	return false
}
