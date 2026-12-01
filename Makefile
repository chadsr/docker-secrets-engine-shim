VERSION  ?= $(shell git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null || echo v0.0.0-dev)
COMMIT   := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE     := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
BUILD_FLAGS := -buildmode=pie -trimpath -mod=readonly -modcacherw
LDFLAGS  := -ldflags "-X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)"

BINS := docker-secrets-engine-shim

.PHONY: all $(BINS) clean test test-ci test-integration

all: $(BINS)

docker-secrets-engine-shim:
	CGO_ENABLED=0 go build $(BUILD_FLAGS) $(LDFLAGS) -o dist/$@ ./cmd/secrets-engine-shim

clean:
	rm -rf dist

test:
	go test -race ./...

test-ci:
	go test -v -race -coverprofile=coverage.txt ./...

# Real pass and secretservice backends; needs pass, gpg, gnome-keyring, dbus and libsecret headers.
# -count=1 skips Go's test cache.
test-integration:
	go test -race -count=1 -v -tags integration ./internal/credstore
