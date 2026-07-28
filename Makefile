.PHONY: build test test-race test-integration clean

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/dexter ./cmd/dexter
	CGO_ENABLED=0 go build -trimpath -o bin/dexter-init ./cmd/dexter-init

test:
	go test ./...

test-race:
	go test -race ./...

test-integration: build
	go test -c -tags=integration -o bin/runner-integration.test ./runner
	systemd-run --user --scope --quiet --collect --same-dir --property=Delegate=yes ./bin/runner-integration.test -test.count=1

clean:
	rm -f bin/dexter bin/dexter-init bin/runner-integration.test
