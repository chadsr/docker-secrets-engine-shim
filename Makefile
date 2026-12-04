VERSION  := $(shell git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null || echo v0.0.0-dev)
COMMIT   := $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
DATE     := $(shell TZ=UTC git log -1 --format=%cd --date=format:%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
	|| date -u +%Y-%m-%dT%H:%M:%SZ)
BUILD_FLAGS := -trimpath -modcacherw -buildvcs=false
LDFLAGS  := -ldflags "-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)"

BINS := docker-secrets-engine-shim

.PHONY: all $(BINS) clean test test-ci test-integration

all: $(BINS)

docker-secrets-engine-shim:
	CGO_ENABLED=0 go build $(BUILD_FLAGS) $(LDFLAGS) -o dist/$@ ./cmd/secrets-engine-shim

clean:
	rm -rf dist coverage.txt

test:
	go test -race ./...

test-ci:
	go test -v -race -coverprofile=coverage.txt ./...

# needs pass, gpg, gnome-keyring, dbus and libsecret headers
test-integration:
	go test -race -count=1 -v -tags integration ./internal/credstore
