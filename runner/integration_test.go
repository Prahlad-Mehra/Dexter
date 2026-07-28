//go:build integration && linux && amd64

package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func integrationRunner(t *testing.T) *Runner {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := wd
	if _, err := os.Stat(filepath.Join(root, "root_for_container")); err != nil {
		root = filepath.Dir(wd)
	}
	r, err := NewRunner(Options{
		Images:      map[string]string{"alpine": filepath.Join(root, "root_for_container")},
		RuntimeRoot: filepath.Join(root, "suspects"),
		InitPath:    filepath.Join(root, "bin", "dexter-init"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConcurrentIsolation(t *testing.T) {
	r := integrationRunner(t)
	const count = 8
	var wg sync.WaitGroup
	errs := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			want := fmt.Sprintf("sandbox-%d", i)
			res, err := r.Run(context.Background(), Request{
				Image: "alpine", Command: "/bin/sh",
				Args: []string{"-c", "cat > /tmp/shared; sleep 0.05; cat /tmp/shared"}, Input: want,
			})
			if err != nil {
				errs <- err
				return
			}
			if res.ExitCode != 0 || res.Output != want {
				errs <- fmt.Errorf("run %d: %+v", i, res)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join("root_for_container", "tmp", "shared")); !os.IsNotExist(err) {
		t.Fatalf("shared lower layer was modified: %v", err)
	}
}

func TestSecurityStateAndNativeCompilation(t *testing.T) {
	r := integrationRunner(t)
	namespaces := []string{"user", "mnt", "pid", "uts", "ipc", "net", "cgroup", "time"}
	hostNamespaces := make(map[string]string, len(namespaces))
	for _, name := range namespaces {
		target, err := os.Readlink(filepath.Join("/proc/self/ns", name))
		if err != nil {
			t.Fatal(err)
		}
		hostNamespaces[name] = target
	}
	res, err := r.Run(context.Background(), Request{
		Command: "/bin/sh", Args: []string{"-c", "id; grep -E '^(CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/self/status; test ! -e /.oldroot; for n in user mnt pid uts ipc net cgroup time; do echo $n=$(readlink /proc/self/ns/$n); done"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"uid=65534", "CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2"} {
		if !strings.Contains(res.Output, want) {
			t.Errorf("missing %q in %q", want, res.Output)
		}
	}
	for name, hostTarget := range hostNamespaces {
		if strings.Contains(res.Output, name+"="+hostTarget) {
			t.Errorf("%s namespace matches host: %s", name, hostTarget)
		}
	}
	source := "#include <stdio.h>\nint main(void){puts(\"ok\");return 0;}\n"
	res, err = r.Run(context.Background(), Request{
		Command: "/bin/sh", Args: []string{"-c", "cat >/tmp/a.c; gcc /tmp/a.c -o /tmp/a && /tmp/a"}, Input: source,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Output != "ok\n" {
		t.Fatalf("compile result: %+v", res)
	}
}

func TestTimeoutKillsProcessTree(t *testing.T) {
	r := integrationRunner(t)
	start := time.Now()
	res, err := r.Run(context.Background(), Request{Command: "/bin/sh", Args: []string{"-c", "sleep 30 & sleep 30"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut || res.Reason != "timeout" {
		t.Fatalf("result: %+v", res)
	}
	if elapsed := time.Since(start); elapsed < 5*time.Second || elapsed > 7*time.Second {
		t.Fatalf("elapsed %s", elapsed)
	}
}

func TestNetworkPolicyAndOutputCap(t *testing.T) {
	r := integrationRunner(t)
	source := `#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
int main(void) {
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return 2;
  close(pair[0]); close(pair[1]);
  errno = 0;
  if (socket(AF_INET, SOCK_STREAM, 0) >= 0 || errno != EPERM) return 3;
  puts("unix-ok inet-denied");
  return 0;
}
`
	res, err := r.Run(context.Background(), Request{
		Command: "/bin/sh", Args: []string{"-c", "cat >/tmp/net.c; gcc /tmp/net.c -o /tmp/net && /tmp/net"}, Input: source,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Output != "unix-ok inet-denied\n" {
		t.Fatalf("network policy result: %+v", res)
	}
	res, err = r.Run(context.Background(), Request{
		Command: "/bin/sh", Args: []string{"-c", "head -c 1100000 /dev/zero | tr '\\000' x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OutputTruncated || len(res.Output) != MaxOutputBytes {
		t.Fatalf("output cap: length=%d truncated=%v", len(res.Output), res.OutputTruncated)
	}
}

func TestMemoryLimitReportsOOM(t *testing.T) {
	r := integrationRunner(t)
	source := `#include <stdlib.h>
#include <string.h>
int main(void) {
  size_t n = 300UL * 1024 * 1024;
  char *p = malloc(n);
  if (!p) return 2;
  memset(p, 1, n);
  for (size_t i = 0; i < n; i += 4096) p[i]++;
  return p[0];
}
`
	res, err := r.Run(context.Background(), Request{
		Command: "/bin/sh", Args: []string{"-c", "cat >/tmp/oom.c; gcc /tmp/oom.c -o /tmp/oom && /tmp/oom"}, Input: source,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Reason != "oom" {
		t.Fatalf("expected OOM result, got %+v", res)
	}
}

func TestPidsLimitStopsForkBurst(t *testing.T) {
	r := integrationRunner(t)
	source := `#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
  pid_t pids[128]; int count = 0;
  while (count < 128) {
    pid_t p = fork();
    if (p < 0) break;
    if (p == 0) { sleep(2); _exit(0); }
    pids[count++] = p;
  }
  int fork_errno = errno;
  printf("children=%d errno=%d\n", count, fork_errno);
  for (int i = 0; i < count; i++) kill(pids[i], SIGKILL);
  while (wait(NULL) > 0) {}
  return count < 64 && fork_errno == EAGAIN ? 0 : 4;
}
`
	res, err := r.Run(context.Background(), Request{
		Command: "/bin/sh", Args: []string{"-c", "cat >/tmp/pids.c; gcc /tmp/pids.c -o /tmp/pids && /tmp/pids"}, Input: source,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Output, "errno=11") {
		t.Fatalf("pids limit result: %+v", res)
	}
}
