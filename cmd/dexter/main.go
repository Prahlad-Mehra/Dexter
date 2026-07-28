//go:build linux && amd64

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Prahlad-Mehra/Dexter/runner"
)

const maxRequestJSON = 8 << 20

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 1 && args[0] == "__delegated" {
		return runDelegated(os.Stdin, os.Stdout)
	}
	if len(args) == 0 || args[0] != "run" {
		fmt.Fprintln(os.Stderr, "usage: dexter run --config FILE|-")
		return 2
	}
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	configPath := flags.String("config", "", "JSON request file, or - for stdin")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if *configPath == "" || flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: dexter run --config FILE|-")
		return 2
	}
	raw, err := readConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	cmd := exec.Command(
		"systemd-run", "--user", "--scope", "--quiet", "--collect",
		"--same-dir", "--property=Delegate=yes", self, "__delegated",
	)
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "start delegated systemd scope: %v\n", err)
		return 1
	}
	return 0
}

func runDelegated(input io.Reader, output io.Writer) int {
	if err := setParentDeathSignal(); err != nil {
		writeError(output, err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	req, err := decodeRequest(input)
	if err != nil {
		writeError(output, err)
		return 2
	}
	cwd, err := os.Getwd()
	if err != nil {
		writeError(output, err)
		return 1
	}
	initPath, err := findInit()
	if err != nil {
		writeError(output, err)
		return 1
	}
	r, err := runner.NewRunner(runner.Options{
		Images:      map[string]string{"alpine": filepath.Join(cwd, "root_for_container")},
		RuntimeRoot: filepath.Join(cwd, "suspects"),
		InitPath:    initPath,
	})
	if err != nil {
		writeError(output, err)
		return 1
	}
	result, err := r.Run(ctx, req)
	if err != nil {
		writeError(output, err)
		return 1
	}
	enc := json.NewEncoder(output)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func setParentDeathSignal() error {
	parent := os.Getppid()
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, 1, uintptr(syscall.SIGTERM), 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("set supervisor parent-death signal: %w", errno)
	}
	if os.Getppid() != parent {
		return errors.New("systemd-run parent exited during supervisor startup")
	}
	return nil
}

func decodeRequest(input io.Reader) (runner.Request, error) {
	var req runner.Request
	dec := json.NewDecoder(io.LimitReader(input, maxRequestJSON+1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return runner.Request{}, fmt.Errorf("decode request: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return runner.Request{}, errors.New("request must contain exactly one JSON object")
	}
	return req, nil
}

func readConfig(path string) ([]byte, error) {
	var reader io.Reader
	if path == "-" {
		reader = os.Stdin
	} else {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		reader = file
	}
	b, err := io.ReadAll(io.LimitReader(reader, maxRequestJSON+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxRequestJSON {
		return nil, fmt.Errorf("request JSON exceeds %d bytes", maxRequestJSON)
	}
	return b, nil
}

func findInit() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	sibling := filepath.Join(filepath.Dir(self), "dexter-init")
	if info, err := os.Stat(sibling); err == nil && info.Mode()&0111 != 0 {
		return sibling, nil
	}
	path, err := exec.LookPath("dexter-init")
	if err != nil {
		return "", errors.New("dexter-init must be built next to dexter or available in PATH")
	}
	return path, nil
}

func writeError(w io.Writer, err error) {
	_ = json.NewEncoder(w).Encode(struct {
		Reason string `json:"reason"`
		Error  string `json:"error"`
	}{Reason: "setup_error", Error: err.Error()})
}
