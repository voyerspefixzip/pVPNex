PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
SYSTEMD_DIR ?= /etc/systemd/system
# Build only with the local toolchain and checksum-verified module cache.
override export GOTOOLCHAIN := local
override export GOPROXY := off
override export GOWORK := off
override export GOVCS := *:off
override export GOFLAGS := -mod=readonly -trimpath -buildvcs=false

VERSION ?= $(strip $(file <VERSION))
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build clean install uninstall screenshots release verify security packages

all: build

build:
	go mod verify
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o pvpnexd  ./cmd/pvpnexd
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o pvpnex   ./cmd/pvpnex
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o pvpnexctl ./cmd/pvpnexctl

# Regenerates the README images from the current UI code. Needs chromium (for
# the colour flag emoji in the server grid) and ImageMagick; only ever run by
# hand, never by CI.
screenshots:
	go run ./tools/screenshot -out assets
	./tools/screenshot/compose.sh assets

clean:
	rm -f pvpnex pvpnexd pvpnexctl

verify:
	go mod verify
	go mod tidy -diff
	go vet ./...
	go test ./...
	go test -race ./...

security:
	@test -d "$(VULNDB)/index" || { echo 'Set VULNDB to a local Go advisory database'; exit 1; }
	govulncheck -db "file://$(abspath $(VULNDB))" ./...

packages: build
	bash tools/packages.sh "$(VERSION)"

release: build
	bash tools/release.sh

ifeq ($(strip $(DESTDIR)),)
install: release
	bash install.sh
uninstall:
	bash uninstall.sh
else
# Staging never changes the running system.
install: build
	install -Dm755 pvpnexd   $(DESTDIR)$(BINDIR)/pvpnexd
	install -Dm755 pvpnex    $(DESTDIR)$(BINDIR)/pvpnex
	install -Dm755 pvpnexctl $(DESTDIR)$(BINDIR)/pvpnexctl
	sed 's|^ExecStart=.*|ExecStart=$(BINDIR)/pvpnexd|' \
		dist/pvpnexd.service | install -Dm644 /dev/stdin $(DESTDIR)$(SYSTEMD_DIR)/pvpnexd.service
	install -Dm644 dist/pvpnex-preboot-killswitch.service $(DESTDIR)$(SYSTEMD_DIR)/pvpnex-preboot-killswitch.service
	install -Dm644 dist/systemd-time-wait-sync-pvpnex-override.conf \
		$(DESTDIR)$(SYSTEMD_DIR)/systemd-time-wait-sync.service.d/pvpnex-override.conf

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/pvpnex
	rm -f $(DESTDIR)$(BINDIR)/pvpnexd
	rm -f $(DESTDIR)$(BINDIR)/pvpnexctl
	rm -f $(DESTDIR)$(SYSTEMD_DIR)/pvpnexd.service
	rm -f $(DESTDIR)$(SYSTEMD_DIR)/pvpnex-preboot-killswitch.service
	rm -f $(DESTDIR)$(SYSTEMD_DIR)/systemd-time-wait-sync.service.d/pvpnex-override.conf
	-rmdir $(DESTDIR)$(SYSTEMD_DIR)/systemd-time-wait-sync.service.d 2>/dev/null || true
endif
