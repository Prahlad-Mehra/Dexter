# Repository Guidelines

## Project Structure & Module Organization

Dexter is a Linux x86-64 rootless sandbox. `cmd/dexter/` contains the JSON CLI; `cmd/dexter-init/` is the locked-thread PID-1 helper. The reusable API lives in `runner/`, while `internal/` owns cgroups, mount/pivot setup, protocols, and seccomp. `root_for_container/` is the shared Alpine base image. Never place run state there: disposable data belongs under `suspects/<uuid>/`.

## Build, Test, and Development Commands

- `make build` creates static `bin/dexter` and `bin/dexter-init` binaries.
- `make test` runs unit tests.
- `make test-race` checks concurrent runner code for races.
- `make test-integration` runs real rootless namespace, OverlayFS, cgroup, compiler, timeout, and concurrency tests inside a delegated user-systemd scope.
- `go vet ./...` reports common correctness issues.
- `gofmt -w cmd internal runner` formats Go source.

Run `./bin/dexter run --config request.json`; see `README.md` for the JSON schema. Integration requires cgroup v2, user systemd, OverlayFS `userxattr`, subordinate UID/GID ranges, and `newuidmap`/`newgidmap`. Never use `sudo` to bypass a failed isolation check.

## Coding Style & Naming Conventions

Follow standard Go idioms. Use short lowercase package names, `PascalCase` exports, and `camelCase` internals. Return contextual errors and keep the public request surface small. Security policy must remain separate from Linux mechanisms. Runner methods must be safe for concurrent use; avoid mutable package globals.

## Testing Guidelines

Use Go's `testing` package and table-driven cases named `TestFunction_Scenario`. Test success and denial paths. Changes to namespaces, mounts, credentials, capabilities, seccomp, cgroups, timeouts, or cleanup require an integration regression test. Missing kernel prerequisites must fail closed, never skip protection silently.

## Security & Filesystem Invariants

Assume payloads are hostile. Every run needs unique namespaces, cgroup, tmpfs upper/work directories, and cleanup. Sandboxes may share the immutable Alpine—or future Ubuntu—OverlayFS lower layer, but never writable state. Mount propagation stays private; `pivot_root` must detach the old root. Temporary setup capabilities exist only inside the new user namespace and must be empty before payload start. Never expose host paths, configure networking, grant `CAP_SYS_ADMIN` to payloads, weaken fixed limits through JSON, or commit `suspects/` contents.

## Commits & Pull Requests

Use focused, imperative commits such as `Enforce cgroup memory limit`. Pull requests must explain threat-model effects, tests run, linked issues, and required kernel features. Include execution logs for isolation changes.
