VERSION := $(shell git describe --tags --always 2>/dev/null | sed 's/^v//' || echo "dev")
BINARY  := peep
PREFIX  ?= /usr/local
LDFLAGS     := -s -w -X github.com/thexsa/peep/internal/cli.Version=$(VERSION)
AIX_LDFLAGS := -X github.com/thexsa/peep/internal/cli.Version=$(VERSION)

ifeq ($(origin RELEASE_VERSION), undefined)
ifeq ($(origin VERSION), command line)
RELEASE_VERSION := $(VERSION)
endif
endif
DOCS_RELEASE_VERSION := $(if $(strip $(RELEASE_VERSION)),v$(patsubst v%,%,$(strip $(RELEASE_VERSION))),)

.PHONY: build build-all install test clean docs-sync docs-check docs-release

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/peep

install: build
	mkdir -p "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/share/man/man1"
	cp $(BINARY) "$(DESTDIR)$(PREFIX)/bin/$(BINARY)"
	chmod 755 "$(DESTDIR)$(PREFIX)/bin/$(BINARY)"
	cp docs/peep.1 "$(DESTDIR)$(PREFIX)/share/man/man1/peep.1"
	chmod 644 "$(DESTDIR)$(PREFIX)/share/man/man1/peep.1"

build-all:
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64   go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64       ./cmd/peep
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64   go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-darwin-amd64       ./cmd/peep
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64   go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64        ./cmd/peep
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64   go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64        ./cmd/peep
	CGO_ENABLED=0 GOOS=linux   GOARCH=ppc64le go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-ppc64le      ./cmd/peep
	CGO_ENABLED=0 GOOS=aix     GOARCH=ppc64   go build -trimpath -ldflags="$(AIX_LDFLAGS)" -o dist/$(BINARY)-aix-ppc64          ./cmd/peep
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64   go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-windows-amd64.exe  ./cmd/peep
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64   go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-windows-arm64.exe  ./cmd/peep

test:
	go test ./...

clean:
	rm -f $(BINARY)
	rm -rf dist/

docs-sync:
	python3 scripts/docs_versions.py --sync

docs-check:
	python3 scripts/docs_versions.py --check

docs-release:
	@if [ -z "$(DOCS_RELEASE_VERSION)" ]; then \
		echo "ERROR: RELEASE_VERSION is required (e.g. make docs-release RELEASE_VERSION=v0.11.0 or make docs-release VERSION=0.11.0)" >&2; \
		exit 1; \
	fi
	@if ! printf '%s\n' "$(DOCS_RELEASE_VERSION)" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$$'; then \
		echo "ERROR: invalid SemVer version '$(DOCS_RELEASE_VERSION)' (expected vX.Y.Z)" >&2; \
		exit 1; \
	fi
	python3 scripts/docs_versions.py --add-version "$(DOCS_RELEASE_VERSION)" --check
