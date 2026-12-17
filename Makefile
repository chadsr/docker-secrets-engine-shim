BINS := docker-secrets-engine-shim

.PHONY: all $(BINS) clean test test-ci test-integration

all: $(BINS)

docker-secrets-engine-shim:
	goreleaser build --snapshot --clean --single-target --output dist/$@

clean:
	rm -rf dist coverage.txt

test:
	go test -race ./...

test-ci:
	go test -v -race -coverprofile=coverage.txt ./...

# needs pass, gpg, gnome-keyring, dbus and libsecret headers
test-integration:
	go test -race -count=1 -v -tags integration ./internal/credstore
