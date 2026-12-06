# HomeLink developer entry points. Nothing here changes host networking:
# `netlab` runs inside a throwaway user + network namespace.

GO_MODULES := ./packages/netengine/... ./services/gateway-agent/...
BIN        := bin
VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS    := -s -w -X main.version=$(VERSION)

.PHONY: all lint test netlab build vuln dist arch-pkg manual clean

all: lint test build

lint:
	@unformatted="$$(gofmt -l packages services)"; \
	if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi
	go vet $(GO_MODULES)
	go vet -tags netlab $(GO_MODULES)

test:
	go test -race -count=1 $(GO_MODULES)

# Data-plane tests with real WireGuard and nftables in disposable namespaces.
# Runs unprivileged via `unshare -rn`. Where unprivileged user namespaces are
# restricted (Ubuntu 24.04 AppArmor default), use: make netlab NETLAB_RUN="sudo unshare -n"
NETLAB_RUN ?= unshare -rn
netlab:
	@mkdir -p $(BIN)
	go test -c -tags netlab -o $(BIN)/netlab-engine.test ./packages/netengine/netlab
	go test -c -tags netlab -o $(BIN)/netlab-gateway.test ./services/gateway-agent/internal/enforce
	go test -c -tags netlab -o $(BIN)/netlab-admin.test ./services/gateway-agent/internal/admin
	cd /tmp && $(NETLAB_RUN) $(CURDIR)/$(BIN)/netlab-engine.test -test.v -test.count=1
	cd /tmp && $(NETLAB_RUN) $(CURDIR)/$(BIN)/netlab-gateway.test -test.v -test.count=1 -test.run 'GatewayEnforces'
	cd /tmp && $(NETLAB_RUN) $(CURDIR)/$(BIN)/netlab-admin.test -test.v -test.count=1 -test.run 'Netlab'


build:
	@mkdir -p $(BIN)
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN)/homelinkctl ./services/gateway-agent/cmd/homelinkctl
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN)/homelink-netd ./services/gateway-agent/cmd/homelink-netd

GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@latest
vuln:
	cd packages/netengine && go run $(GOVULNCHECK) ./...
	cd services/gateway-agent && go run $(GOVULNCHECK) ./...

PKG_VERSION := $(shell sed -n 's/^pkgver=//p' packaging/arch/PKGBUILD)
DIST        := dist/homelink-$(PKG_VERSION).tar.gz

# dist packs the working tree (sources only) for packaging.
dist:
	mkdir -p dist
	tar --exclude-vcs --exclude=./bin --exclude=./dist --exclude='*.test' \
		--transform 's,^\.,homelink-$(PKG_VERSION),' -czf $(DIST) .

# arch-pkg builds the Arch package (does not install it).
arch-pkg: dist
	rm -rf dist/arch && mkdir -p dist/arch
	cp $(DIST) packaging/arch/homelink-gateway.install dist/arch/
	sed "s/@SHA256@/$$(sha256sum $(DIST) | cut -d' ' -f1)/" packaging/arch/PKGBUILD > dist/arch/PKGBUILD
	cd dist/arch && makepkg --force --cleanbuild

# manual renders docs/manual as a PDF (needs Chrome or Chromium and poppler).
manual:
	python3 tools/manual/build_pdf.py

clean:
	rm -rf $(BIN) dist
