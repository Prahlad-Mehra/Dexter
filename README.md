# Dexter

Dexter Prototype 1 is a Linux x86-64 rootless code sandbox. Concurrent runs
share the Alpine filesystem in `root_for_container/` as an immutable OverlayFS
lower layer while receiving independent, disposable writable layers.

## Prerequisites

- Linux with user, mount, PID, UTS, IPC, network, cgroup, and time namespaces
- cgroup v2 and a running user systemd manager
- unprivileged OverlayFS with `userxattr`
- `newuidmap`/`newgidmap` and at least 65,535 subordinate IDs in `/etc/subuid`
  and `/etc/subgid`

Dexter fails closed when a prerequisite is unavailable. Do not use `sudo`.

## Build and run

```sh
make build
printf '%s\n' '{"image":"alpine","command":"/bin/echo","args":["hello"]}' > request.json
./bin/dexter run --config request.json
```

The request accepts an optional `input` string (maximum 1 MiB). Payload stdout
and stderr are merged into one result `output` field capped at 1 MiB. The CLI
automatically enters a delegated user-systemd scope. Each payload receives at
most five seconds, 256 MiB memory, no swap, 64 tasks, one CPU, and a 64 MiB
writable layer.

Run `make test`, `make test-race`, and `make test-integration` before review.

For a from-first-principles explanation of every process, pipe, namespace,
mount, privilege transition, cgroup, seccomp rule, timeout, and cleanup path,
read [The Dexter Bible](docs/DEXTER_BIBLE.md).
