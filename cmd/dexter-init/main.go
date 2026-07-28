//go:build linux && amd64

package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"

	"github.com/Prahlad-Mehra/Dexter/internal/initproc"
)

func init() {
	runtime.LockOSThread()
	runtime.GOMAXPROCS(1)
}

func main() {
	if len(os.Args) != 2 || os.Args[1] != "--mapped" {
		mapped := os.NewFile(5, "mapped")
		if mapped == nil {
			fmt.Fprintln(os.Stderr, "mapping handshake fd is unavailable")
			os.Exit(125)
		}
		var signal [1]byte
		if _, err := io.ReadFull(mapped, signal[:]); err != nil {
			fmt.Fprintf(os.Stderr, "wait for uid/gid mappings: %v\n", err)
			os.Exit(125)
		}
		_ = mapped.Close()
		if err := syscall.Exec("/proc/self/exe", []string{"dexter-init", "--mapped"}, []string{}); err != nil {
			fmt.Fprintf(os.Stderr, "re-exec mapped init: %v\n", err)
			os.Exit(125)
		}
	}
	os.Exit(initproc.Main())
}
