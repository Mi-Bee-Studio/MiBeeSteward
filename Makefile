BINARY_NAME=mibee-steward
VERSION?=$(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS=-s -w -X mibee-steward/internal/version.Version=$(VERSION)
# Release builds inject the base64 Ed25519 public key used to verify the
# embedded agent release manifest (agent-baseline artifact from CI).
AGENT_MANIFEST_PUBLIC_KEY?=
ifneq ($(strip $(AGENT_MANIFEST_PUBLIC_KEY)),)
LDFLAGS += -X mibee-steward/internal/agentupdate.BuiltinPublicKey=$(AGENT_MANIFEST_PUBLIC_KEY)
endif
BUILD_DIR=bin

.PHONY: sync-webserver-brands all build build-all build-frontend build-server build-with-ebpf build-with-lldp build-with-arpscan build-full build-linux-amd64 build-linux-arm64 build-linux-arm package-openwrt package-openwrt-ipk package-openwrt-apk package-openwrt-agent-rs package-openwrt-agent-rs-ipk package-openwrt-agent-rs-apk openwrt-stage openwrt-agent-stage check-openwrt feed-index package-deb package-rpm package-agent-deb package-agent-rpm deb-center-stage deb-agent-stage check-nfpm clean test coverage coverage-gate coverage-bump coverage-agent-rs coverage-agent-rs-gate coverage-agent-rs-bump dev migrate-up sync-fingerprints sync-device-types sync-oui-curated docs-changelog-sync fpimport sync-agent-rs-assets check-agent-rs-assets build-agent-rs test-agent-rs docker-build docker-build-priv docker-up docker-up-bridge docker-up-macvlan docker-down docker-logs

all: build

build-frontend:
	cd web && npm run build

build-server: sync-device-types sync-oui-curated sync-webserver-brands
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/server/

# Discovery agent (distributed mode): the Rust agent (agent-rs/, issue #471)
# is the ONLY agent. The former Go agent (cmd/agent) was retired 2026-10-09.
# ZIG_EXE: cargo-zigbuild + ziglang 0.13; the ZIG command env var is REQUIRED
# on the Windows dev host (the pyenv python3 shim resolves to a Python without
# ziglang — see agent-rs/README).
ZIG_EXE := $(shell python -c 'import ziglang,os;print(os.path.join(os.path.dirname(ziglang.__file__),"zig.exe"))' 2>/dev/null)
build-agent-rs: sync-agent-rs-assets
	cd agent-rs && CARGO_ZIGBUILD_ZIG_COMMAND="$(ZIG_EXE)" cargo zigbuild --release 		--target aarch64-unknown-linux-musl -p mibee-agent 		&& CARGO_ZIGBUILD_ZIG_COMMAND="$(ZIG_EXE)" cargo zigbuild --release 		--target armv7-unknown-linux-musleabihf -p mibee-agent
test-agent-rs:
	cd agent-rs && cargo test

# Rust agent (agent-rs/, issue #471). cargo-zigbuild + ziglang 0.13; the
# ZIG command env var is REQUIRED on the Windows dev host (the pyenv
# python3 shim resolves to a Python without ziglang — see agent-rs/README).
ZIG_EXE := $(shell python -c 'import ziglang,os;print(os.path.join(os.path.dirname(ziglang.__file__),"zig.exe"))' 2>/dev/null)
build-agent-rs: sync-agent-rs-assets
	cd agent-rs && CARGO_ZIGBUILD_ZIG_COMMAND="$(ZIG_EXE)" cargo zigbuild --release 		--target aarch64-unknown-linux-musl -p mibee-agent 		&& CARGO_ZIGBUILD_ZIG_COMMAND="$(ZIG_EXE)" cargo zigbuild --release 		--target armv7-unknown-linux-musleabihf -p mibee-agent
test-agent-rs:
	cd agent-rs && cargo test

# Feature-on agent builds (#498): same static-musl artifacts plus the aya
# eBPF loader. Default builds stay byte-identical — the feature is additive.
build-agent-rs-ebpf: sync-agent-rs-assets
	cd agent-rs && CARGO_ZIGBUILD_ZIG_COMMAND="$(ZIG_EXE)" cargo zigbuild --release 		--target aarch64-unknown-linux-musl -p mibee-agent --features ebpf 		&& CARGO_ZIGBUILD_ZIG_COMMAND="$(ZIG_EXE)" cargo zigbuild --release 		--target armv7-unknown-linux-musleabihf -p mibee-agent --features ebpf

build: build-frontend build-server

build-all: build-frontend sync-device-types sync-oui-curated
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 ./cmd/server/
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 ./cmd/server/
	GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm ./cmd/server/

build-linux-amd64: sync-device-types sync-oui-curated
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 ./cmd/server/

build-linux-arm64: sync-device-types sync-oui-curated
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 ./cmd/server/

# ARM 32-bit (ARMv7) — targets older ARM routers/boards (GL.iNet AR300, etc.).
# GOARM=7 is the modern soft-float baseline; the README's cross-compile section
# documents this arch for OpenWrt form B/C. MIPS is NOT supported (modernc/libc).
build-linux-arm: sync-device-types sync-oui-curated
	GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm ./cmd/server/

# Bundle the center for OpenWrt / iStoreOS routers (form C, no Docker): arm64
# binary + procd init script + example config + on-router installer, packed as
# one self-contained tar.gz. GOARCH=arm64 covers aarch64 routers (NanoPi R5S,
# GL.iNet mt798x, ipq807x); override GOARCH=arm for ARMv7. On the router:
#   tar -xzf mibee-steward-openwrt-arm64-*.tar.gz && ./install.sh
# (install.sh lays down binary + init, generates /etc/mibee/config.yaml on
# first install — random jwt_secret + admin password, LAN cidr from uci —
# fixes ping_group_range, then enables + starts + health-checks the service.)
# build-frontend is required because the server embeds web/dist (go:embed
# all:dist). Scripts are piped through `tr -d '\r'` so a CRLF working tree
# (Windows autocrlf) can never ship scripts busybox ash can't parse.
package-openwrt: GOARCH?=arm64
package-openwrt: build-frontend sync-device-types sync-oui-curated
	GOOS=linux GOARCH=$(GOARCH) CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-$(GOARCH) ./cmd/server/
	@rm -rf $(BUILD_DIR)/openwrt-pkg && mkdir -p $(BUILD_DIR)/openwrt-pkg
	cp $(BUILD_DIR)/$(BINARY_NAME)-linux-$(GOARCH) $(BUILD_DIR)/openwrt-pkg/mibee-steward
	tr -d '\r' < deploy/openwrt/mibee-steward.init > $(BUILD_DIR)/openwrt-pkg/mibee-steward.init
	tr -d '\r' < deploy/openwrt/install.sh > $(BUILD_DIR)/openwrt-pkg/install.sh
	tr -d '\r' < deploy/openwrt/detect-lans.sh > $(BUILD_DIR)/openwrt-pkg/detect-lans.sh
	tr -d '\r' < deploy/openwrt/migrate-config.sh > $(BUILD_DIR)/openwrt-pkg/migrate-config.sh
	tr -d '\r' < configs/config.example.yaml > $(BUILD_DIR)/openwrt-pkg/config.example.yaml
	chmod +x $(BUILD_DIR)/openwrt-pkg/install.sh $(BUILD_DIR)/openwrt-pkg/detect-lans.sh $(BUILD_DIR)/openwrt-pkg/migrate-config.sh
	tar -czf $(BUILD_DIR)/mibee-steward-openwrt-$(GOARCH)-$(VERSION).tar.gz -C $(BUILD_DIR)/openwrt-pkg mibee-steward mibee-steward.init install.sh detect-lans.sh migrate-config.sh config.example.yaml
	@rm -rf $(BUILD_DIR)/openwrt-pkg
	@echo "-> $(BUILD_DIR)/mibee-steward-openwrt-$(GOARCH)-$(VERSION).tar.gz  (scp to router, extract, ./install.sh)"

# Shared staging root for the router package formats (.ipk / .apk): the
# binary + procd init + example config + installer laid out exactly as they
# land on the router. GOARCH is inherited from the package target that pulls
# this in (package-openwrt-ipk / package-openwrt-apk).
#
# Router-package variant controls (#499): PKG_TAGS passes optional build tags
# into the staged center binary, PKG_DEPS becomes the package's runtime
# dependency line (ipk Depends / apk depend). The eBPF-enabled variant, for a
# kernel >= 6.6 router — the loader attaches via TCX, which needs NO clsact
# qdisc and no tc userland (#535 matrix correction; the classic-TC fallback
# does not exist in the center loader, kernel < 6.6 degrades instead):
#   make package-openwrt-ipk PKG_TAGS=WITH_EBPF PKG_DEPS="+kmod-sched-bpf"
# The Go loader is built in (no libbpf userland needed); procd runs the
# service as root, so no extra capability wiring is required.
PKG_TAGS ?=
PKG_DEPS ?=
export PKG_DEPS
openwrt-stage: build-frontend sync-device-types sync-oui-curated
	@rm -rf $(BUILD_DIR)/openwrt-stage
	@mkdir -p $(BUILD_DIR)/openwrt-stage/usr/bin $(BUILD_DIR)/openwrt-stage/etc/init.d $(BUILD_DIR)/openwrt-stage/etc/mibee $(BUILD_DIR)/openwrt-stage/usr/lib/mibee \
	        $(BUILD_DIR)/openwrt-stage/usr/lib/lua/luci/controller $(BUILD_DIR)/openwrt-stage/usr/lib/lua/luci/view/mibee
	GOOS=linux GOARCH=$(GOARCH) CGO_ENABLED=0 go build $(if $(PKG_TAGS),-tags $(PKG_TAGS),) -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/openwrt-stage/usr/bin/mibee-steward ./cmd/server/
	tr -d '\r' < deploy/openwrt/mibee-steward.init > $(BUILD_DIR)/openwrt-stage/etc/init.d/mibee-steward
	tr -d '\r' < configs/config.example.yaml     > $(BUILD_DIR)/openwrt-stage/etc/mibee/config.example.yaml
	tr -d '\r' < deploy/openwrt/install.sh       > $(BUILD_DIR)/openwrt-stage/usr/lib/mibee/install.sh
	tr -d '\r' < deploy/openwrt/detect-lans.sh   > $(BUILD_DIR)/openwrt-stage/usr/lib/mibee/detect-lans.sh
	tr -d '\r' < deploy/openwrt/migrate-config.sh > $(BUILD_DIR)/openwrt-stage/usr/lib/mibee/migrate-config.sh
	tr -d '\r' < deploy/openwrt/luci/luci-helper.sh > $(BUILD_DIR)/openwrt-stage/usr/lib/mibee/luci-helper.sh
	tr -d '\r' < deploy/openwrt/luci/luci-apply.sh  > $(BUILD_DIR)/openwrt-stage/usr/lib/mibee/luci-apply.sh
# LuCI integration (inert files on builds without LuCI — no hard Depends):
# classic Lua controller + plain templates; no luci-compat/CBI dependency.
	tr -d '\r' < deploy/openwrt/luci/controller/mibee.lua > $(BUILD_DIR)/openwrt-stage/usr/lib/lua/luci/controller/mibee.lua
	tr -d '\r' < deploy/openwrt/luci/view/mibee/status.htm   > $(BUILD_DIR)/openwrt-stage/usr/lib/lua/luci/view/mibee/status.htm
	tr -d '\r' < deploy/openwrt/luci/view/mibee/settings.htm > $(BUILD_DIR)/openwrt-stage/usr/lib/lua/luci/view/mibee/settings.htm
	chmod 755 $(BUILD_DIR)/openwrt-stage/etc/init.d/mibee-steward $(BUILD_DIR)/openwrt-stage/usr/lib/mibee/install.sh $(BUILD_DIR)/openwrt-stage/usr/lib/mibee/detect-lans.sh $(BUILD_DIR)/openwrt-stage/usr/lib/mibee/migrate-config.sh $(BUILD_DIR)/openwrt-stage/usr/lib/mibee/luci-helper.sh $(BUILD_DIR)/openwrt-stage/usr/lib/mibee/luci-apply.sh
# Guard: none of the staged router files may carry a CR byte. busybox ash
# happens to tolerate CRLF scripts and Go's YAML reader tolerates CRLF
# configs, but LuCI's template parser does NOT (a raw \r inside a write("...")
# literal = "unfinished string" — field-found on iStoreOS 24.10 / R68S when
# a Makefile edit silently corrupted the tr -d patterns above). usr/bin is
# excluded: the ELF binary legitimately contains \r bytes.
	@if grep -rlq $$(printf '\r') $(BUILD_DIR)/openwrt-stage/etc $(BUILD_DIR)/openwrt-stage/usr/lib; then \
		echo "ERROR: CR bytes found in staged router files (a tr -d step above is broken?):"; \
		grep -rl $$(printf '\r') $(BUILD_DIR)/openwrt-stage/etc $(BUILD_DIR)/openwrt-stage/usr/lib; \
		exit 1; \
	fi

# Hand-rolled .ipk for opkg (OpenWrt 22.03/23.05-based iStoreOS and older):
# install/upgrade/remove via opkg with lifecycle scripts (preinst arch gate,
# postinst = install.sh --from-ipk, prerm stop+disable, postrm keeps data).
# Architecture is "all" — the binary is CGO-free/static, so the arch gate is
# the preinst uname check + postinst -version smoke run, not a toolchain
# match. Format mirrors modern feed ipks byte-for-byte: gzip(tar(./debian-
# binary, ./data.tar.gz, ./control.tar.gz)) — NOT the legacy ar container
# (field-rejected by iStoreOS opkg as "Malformed package file").
package-openwrt-ipk: GOARCH?=arm64
package-openwrt-ipk: openwrt-stage
	PKG_VER=$$(echo "$(VERSION)" | sed 's/^v//'); \
	sh ./deploy/openwrt/mkipk.sh $(BUILD_DIR)/openwrt-stage $$PKG_VER $(GOARCH) $(BUILD_DIR)/mibee-steward_$${PKG_VER}_$(GOARCH).ipk center

# Hand-rolled .apk for apk-tools (OpenWrt 24.10+ / iStoreOS builds that
# replaced opkg): same content and lifecycle as the .ipk in the apk v2
# package format (gzip tar: .PKGINFO + dot-prefixed scripts first, payload
# after). Install with: apk add --allow-untrusted <file>.apk
package-openwrt-apk: GOARCH?=arm64
package-openwrt-apk: openwrt-stage
	PKG_VER=$$(echo "$(VERSION)" | sed 's/^v//'); \
	sh ./deploy/openwrt/mkapk.sh $(BUILD_DIR)/openwrt-stage $$PKG_VER $(GOARCH) $(BUILD_DIR)/mibee-steward_$${PKG_VER}_$(GOARCH).apk center

# ── Router packages for the AGENT (form B, Rust agent-rs/): the same three
# install forms as the center packages — tarball (scp + ./agent-install.sh),
# .ipk (opkg), .apk (OpenWrt 24.10+ apk-tools). No frontend, no LuCI files.
# The binary is the static musl build from the agent-rs workspace: the stage
# rule builds it via cargo-zigbuild (same toolchain as build-agent-rs) unless
# AGENT_BIN points at an already-built binary — the release pipeline sets
# AGENT_BIN to reuse the binaries its agent-rs job just built.
AGENT_TRIPLE_amd64 = x86_64-unknown-linux-musl
AGENT_TRIPLE_arm64 = aarch64-unknown-linux-musl
AGENT_TRIPLE_arm = armv7-unknown-linux-musleabihf

openwrt-agent-stage: GOARCH?=arm64
openwrt-agent-stage:
	@rm -rf $(BUILD_DIR)/openwrt-agent-stage
	@mkdir -p $(BUILD_DIR)/openwrt-agent-stage/usr/bin $(BUILD_DIR)/openwrt-agent-stage/etc/init.d $(BUILD_DIR)/openwrt-agent-stage/etc/mibee $(BUILD_DIR)/openwrt-agent-stage/usr/lib/mibee
ifeq ($(strip $(AGENT_BIN)),)
	cd agent-rs && CARGO_ZIGBUILD_ZIG_COMMAND="$(ZIG_EXE)" cargo zigbuild --release --target $(AGENT_TRIPLE_$(GOARCH)) -p mibee-agent
	cp agent-rs/target/$(AGENT_TRIPLE_$(GOARCH))/release/mibee-agent $(BUILD_DIR)/openwrt-agent-stage/usr/bin/mibee-agent
else
	cp $(AGENT_BIN) $(BUILD_DIR)/openwrt-agent-stage/usr/bin/mibee-agent
endif
	tr -d '\r' < agent-rs/deploy/openwrt/mibee-agent.init   > $(BUILD_DIR)/openwrt-agent-stage/etc/init.d/mibee-agent
	tr -d '\r' < configs/agent.example.yaml                > $(BUILD_DIR)/openwrt-agent-stage/etc/mibee/agent.example.yaml
	tr -d '\r' < agent-rs/deploy/openwrt/agent-install.sh  > $(BUILD_DIR)/openwrt-agent-stage/usr/lib/mibee/agent-install.sh
	chmod 755 $(BUILD_DIR)/openwrt-agent-stage/etc/init.d/mibee-agent $(BUILD_DIR)/openwrt-agent-stage/usr/lib/mibee/agent-install.sh
	@if grep -rlq $$(printf '\r') $(BUILD_DIR)/openwrt-agent-stage/etc $(BUILD_DIR)/openwrt-agent-stage/usr/lib; then \
		echo "ERROR: CR bytes found in staged agent router files (a tr -d step above is broken?):"; \
		grep -rl $$(printf '\r') $(BUILD_DIR)/openwrt-agent-stage/etc $(BUILD_DIR)/openwrt-agent-stage/usr/lib; \
		exit 1; \
	fi

# Tarball form: the field-proven install flow (extract; ./agent-install.sh).
# Member names match the old Go tarball exactly so existing runbooks hold.
package-openwrt-agent-rs: GOARCH?=arm64
package-openwrt-agent-rs: openwrt-agent-stage
	@rm -rf $(BUILD_DIR)/openwrt-agent-pkg && mkdir -p $(BUILD_DIR)/openwrt-agent-pkg
	cp $(BUILD_DIR)/openwrt-agent-stage/usr/bin/mibee-agent $(BUILD_DIR)/openwrt-agent-pkg/mibee-agent
	cp $(BUILD_DIR)/openwrt-agent-stage/etc/init.d/mibee-agent $(BUILD_DIR)/openwrt-agent-pkg/mibee-agent.init
	cp $(BUILD_DIR)/openwrt-agent-stage/etc/mibee/agent.example.yaml $(BUILD_DIR)/openwrt-agent-pkg/agent.example.yaml
	cp $(BUILD_DIR)/openwrt-agent-stage/usr/lib/mibee/agent-install.sh $(BUILD_DIR)/openwrt-agent-pkg/agent-install.sh
	chmod 755 $(BUILD_DIR)/openwrt-agent-pkg/agent-install.sh
	tar -czf $(BUILD_DIR)/mibee-agent-openwrt-$(GOARCH)-$(VERSION).tar.gz -C $(BUILD_DIR)/openwrt-agent-pkg mibee-agent mibee-agent.init agent-install.sh agent.example.yaml
	@rm -rf $(BUILD_DIR)/openwrt-agent-pkg
	@echo "-> $(BUILD_DIR)/mibee-agent-openwrt-$(GOARCH)-$(VERSION).tar.gz  (scp to router, extract, ./agent-install.sh)"

package-openwrt-agent-rs-ipk: GOARCH?=arm64
package-openwrt-agent-rs-ipk: openwrt-agent-stage
	PKG_VER=$$(echo "$(VERSION)" | sed 's/^v//'); \
	sh ./deploy/openwrt/mkipk.sh $(BUILD_DIR)/openwrt-agent-stage $$PKG_VER $(GOARCH) $(BUILD_DIR)/mibee-agent_$${PKG_VER}_$(GOARCH).ipk agent

package-openwrt-agent-rs-apk: GOARCH?=arm64
package-openwrt-agent-rs-apk: openwrt-agent-stage
	PKG_VER=$$(echo "$(VERSION)" | sed 's/^v//'); \
	sh ./deploy/openwrt/mkapk.sh $(BUILD_DIR)/openwrt-agent-stage $$PKG_VER $(GOARCH) $(BUILD_DIR)/mibee-agent_$${PKG_VER}_$(GOARCH).apk agent

# ── deb/rpm packages (nfpm, #620): center + agent for the Debian/RHEL ──
# families. One nfpm recipe per product (deploy/nfpm/{center,agent}.yaml)
# produces BOTH formats; version/arch/staging root flow in as env vars.
# Three arches: amd64 / arm64 / arm (deb armhf, rpm armv7hl — nfpm converts
# internally). The layout follows 方案 A exactly (deploy/mibee-steward.service
# hardcodes /opt/mibee-steward + numeric uid 1000): first-install config
# generation lives in the postinst, upgrades never touch an existing config
# (same semantics as the OpenWrt installers). Scripts are piped through
# `tr -d '\r'` — a CRLF Windows checkout must not ship into packages.
# CENTER_BIN / AGENT_BIN: reuse an already-built binary instead of building
# here (the release pipeline's deb-rpm job sets both; GOARCH still selects
# the package arch + build arch when unset).
# NFPM runs via `go run` with the GOOS/GOARCH/GOARM env STRIPPED: callers
# pass GOARCH=<arm> on the make command line, and an inherited GOARCH would
# make go run cross-compile nfpm itself into a binary the host can't exec.
NFPM_REF ?= v2.48.0
NFPM = env -u GOOS -u GOARCH -u GOARM go run github.com/goreleaser/nfpm/v2/cmd/nfpm@$(NFPM_REF)
PKG_VER = $(patsubst v%,%,$(VERSION))
# deb-family arch names per GOARCH; the rpm OUTPUT filenames spell the rpm
# names out for convention's sake (nfpm derives them from the deb-style one).
DEB_ARCH_amd64 = amd64
DEB_ARCH_arm64 = arm64
DEB_ARCH_arm = armhf
RPM_ARCH_amd64 = x86_64
RPM_ARCH_arm64 = aarch64
RPM_ARCH_arm = armv7hl
DEBARCH = $(DEB_ARCH_$(GOARCH))
RPMARCH = $(RPM_ARCH_$(GOARCH))

deb-center-stage: GOARCH?=amd64
# A reused CENTER_BIN skips the frontend+build chain entirely (CI passes
# binaries its release job already built); building here needs the embedded
# frontend, hence the conditional build-frontend prerequisite.
deb-center-stage: $(if $(strip $(CENTER_BIN)),,build-frontend) sync-device-types sync-oui-curated sync-webserver-brands
	@rm -rf $(BUILD_DIR)/deb-center-stage
	@mkdir -p $(BUILD_DIR)/deb-center-stage
ifeq ($(strip $(CENTER_BIN)),)
	GOOS=linux GOARCH=$(GOARCH) GOARM=7 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/deb-center-stage/mibee-steward ./cmd/server/
else
	cp $(CENTER_BIN) $(BUILD_DIR)/deb-center-stage/mibee-steward
endif
	tr -d '\r' < configs/config.example.yaml     > $(BUILD_DIR)/deb-center-stage/config.example.yaml
	tr -d '\r' < configs/config.production.yaml  > $(BUILD_DIR)/deb-center-stage/config.production.yaml
	tr -d '\r' < scripts/backup.sh               > $(BUILD_DIR)/deb-center-stage/backup.sh
	tr -d '\r' < deploy/mibee-steward.service    > $(BUILD_DIR)/deb-center-stage/mibee-steward.service
	tr -d '\r' < deploy/logrotate.conf           > $(BUILD_DIR)/deb-center-stage/logrotate.conf
	tr -d '\r' < deploy/env.example              > $(BUILD_DIR)/deb-center-stage/env.example
	tr -d '\r' < deploy/nfpm/center-postinst.sh  > $(BUILD_DIR)/deb-center-stage/postinst
	tr -d '\r' < deploy/nfpm/center-prerm.sh     > $(BUILD_DIR)/deb-center-stage/prerm
	tr -d '\r' < deploy/nfpm/center-postrm.sh    > $(BUILD_DIR)/deb-center-stage/postrm
	chmod 755 $(BUILD_DIR)/deb-center-stage/mibee-steward $(BUILD_DIR)/deb-center-stage/backup.sh \
	        $(BUILD_DIR)/deb-center-stage/postinst $(BUILD_DIR)/deb-center-stage/prerm $(BUILD_DIR)/deb-center-stage/postrm
	# Guard: none of the staged files may carry a CR byte — EXCEPT the ELF
	# binary, which legitimately contains 0x0D bytes (same doctrine as
	# openwrt-stage's usr/bin exclusion; first field-found in the v0.8.0
	# tag run, when the guard rejected the real ELF on CI).
	@if grep -rlq $$(printf '\r') --exclude=mibee-steward $(BUILD_DIR)/deb-center-stage; then \
		echo "ERROR: CR bytes found in staged deb/rpm files (a tr -d step above is broken?):"; \
		grep -rl $$(printf '\r') --exclude=mibee-steward $(BUILD_DIR)/deb-center-stage; \
		exit 1; \
	fi

package-deb: GOARCH?=amd64
package-deb: deb-center-stage
	NFPM_VERSION="$(PKG_VER)" NFPM_ARCH="$(DEBARCH)" \
		$(NFPM) package -f deploy/nfpm/center.yaml -p deb \
		-t $(BUILD_DIR)/mibee-steward_$(PKG_VER)_$(DEBARCH).deb
	@echo "-> $(BUILD_DIR)/mibee-steward_$(PKG_VER)_$(DEBARCH).deb"

package-rpm: GOARCH?=amd64
package-rpm: deb-center-stage
	NFPM_VERSION="$(PKG_VER)" NFPM_ARCH="$(DEBARCH)" \
		$(NFPM) package -f deploy/nfpm/center.yaml -p rpm \
		-t $(BUILD_DIR)/mibee-steward-$(PKG_VER)-1.$(RPMARCH).rpm
	@echo "-> $(BUILD_DIR)/mibee-steward-$(PKG_VER)-1.$(RPMARCH).rpm"

deb-agent-stage: GOARCH?=amd64
deb-agent-stage:
	@rm -rf $(BUILD_DIR)/deb-agent-stage
	@mkdir -p $(BUILD_DIR)/deb-agent-stage
ifeq ($(strip $(AGENT_BIN)),)
	cd agent-rs && CARGO_ZIGBUILD_ZIG_COMMAND="$(ZIG_EXE)" cargo zigbuild --release --target $(AGENT_TRIPLE_$(GOARCH)) -p mibee-agent
	cp agent-rs/target/$(AGENT_TRIPLE_$(GOARCH))/release/mibee-agent $(BUILD_DIR)/deb-agent-stage/mibee-agent
else
	cp $(AGENT_BIN) $(BUILD_DIR)/deb-agent-stage/mibee-agent
endif
	tr -d '\r' < configs/agent.example.yaml                   > $(BUILD_DIR)/deb-agent-stage/agent.example.yaml
	tr -d '\r' < agent-rs/deploy/systemd/mibee-agent.service  > $(BUILD_DIR)/deb-agent-stage/mibee-agent.service
	tr -d '\r' < deploy/nfpm/agent-postinst.sh                > $(BUILD_DIR)/deb-agent-stage/postinst
	tr -d '\r' < deploy/nfpm/agent-prerm.sh                   > $(BUILD_DIR)/deb-agent-stage/prerm
	tr -d '\r' < deploy/nfpm/agent-postrm.sh                  > $(BUILD_DIR)/deb-agent-stage/postrm
	chmod 755 $(BUILD_DIR)/deb-agent-stage/mibee-agent $(BUILD_DIR)/deb-agent-stage/postinst \
	        $(BUILD_DIR)/deb-agent-stage/prerm $(BUILD_DIR)/deb-agent-stage/postrm
	# Same guard + ELF exclusion as the center stage above.
	@if grep -rlq $$(printf '\r') --exclude=mibee-agent $(BUILD_DIR)/deb-agent-stage; then \
		echo "ERROR: CR bytes found in staged agent deb/rpm files (a tr -d step above is broken?):"; \
		grep -rl $$(printf '\r') --exclude=mibee-agent $(BUILD_DIR)/deb-agent-stage; \
		exit 1; \
	fi

package-agent-deb: GOARCH?=amd64
package-agent-deb: deb-agent-stage
	NFPM_VERSION="$(PKG_VER)" NFPM_ARCH="$(DEBARCH)" \
		$(NFPM) package -f deploy/nfpm/agent.yaml -p deb \
		-t $(BUILD_DIR)/mibee-agent_$(PKG_VER)_$(DEBARCH).deb
	@echo "-> $(BUILD_DIR)/mibee-agent_$(PKG_VER)_$(DEBARCH).deb"

package-agent-rpm: GOARCH?=amd64
package-agent-rpm: deb-agent-stage
	NFPM_VERSION="$(PKG_VER)" NFPM_ARCH="$(DEBARCH)" \
		$(NFPM) package -f deploy/nfpm/agent.yaml -p rpm \
		-t $(BUILD_DIR)/mibee-agent-$(PKG_VER)-1.$(RPMARCH).rpm
	@echo "-> $(BUILD_DIR)/mibee-agent-$(PKG_VER)-1.$(RPMARCH).rpm"

# Static assertions on the deb/rpm packaging sources (#620), same
# git-index doctrine as check-openwrt: CR scan + sh -n on the committed
# lifecycle scripts (a CRLF Windows working tree must not false-positive).
check-nfpm:
	@for f in deploy/nfpm/center.yaml deploy/nfpm/agent.yaml \
	          deploy/nfpm/center-postinst.sh deploy/nfpm/center-prerm.sh deploy/nfpm/center-postrm.sh \
	          deploy/nfpm/agent-postinst.sh deploy/nfpm/agent-prerm.sh deploy/nfpm/agent-postrm.sh \
	          agent-rs/deploy/systemd/mibee-agent.service; do \
		if git show :$$f 2>/dev/null | grep -q $$(printf '\r'); then \
			echo "ERROR: CR byte in committed $$f — scripts/units must be LF-only"; exit 1; \
		fi; \
	done; echo "-> no CR bytes in committed deb/rpm sources"
	@for f in deploy/nfpm/center-postinst.sh deploy/nfpm/center-prerm.sh deploy/nfpm/center-postrm.sh \
	          deploy/nfpm/agent-postinst.sh deploy/nfpm/agent-prerm.sh deploy/nfpm/agent-postrm.sh; do \
		if ! git show :$$f 2>/dev/null | sh -n; then \
			echo "ERROR: sh -n failed on committed $$f"; exit 1; \
		fi; \
	done; echo "-> sh -n OK on committed deb/rpm scripts"

# Static assertions on the OpenWrt packaging sources (#358). The R68S field
# session (iStoreOS 24.10, #355) proved this class of bug goes "local-green,
# on-router-dead": a LuCI template with a raw CR byte white-screens with
# "unfinished string", a Lua syntax slip kills the whole controller, and none
# of it is caught by go test. Fast (no build): luac -p on the controller,
# CR-byte scan + sh -n on the committed router sources, and the POSIX-sh test
# harnesses actually EXECUTED (detect-lans/migrate-config — committed tests
# that only ever got syntax-checked would drift silently). The full packaging
# smoke is `make package-openwrt-ipk` (openwrt-stage CR guard + mkipk.sh),
# exercised by the CI `openwrt` job. CR/sh checks read the GIT INDEX (`git
# show :file`) — a CRLF Windows working tree must not false-positive on files
# the committed tree stores as LF.
check-openwrt:
	@LUAC="" && for c in luac5.1 luac5.4 luac; do \
		command -v $$c >/dev/null 2>&1 && { LUAC=$$(command -v $$c); break; }; \
	done; \
	if [ -z "$$LUAC" ]; then \
		echo "ERROR: no luac found (apt install lua5.1) - LuCI controller syntax check cannot run"; exit 1; \
	fi; \
	echo "-> $$LUAC -p deploy/openwrt/luci/controller/mibee.lua"; \
	$$LUAC -p deploy/openwrt/luci/controller/mibee.lua
	@for f in deploy/openwrt/luci/view/mibee/status.htm deploy/openwrt/luci/view/mibee/settings.htm \
	          deploy/openwrt/install.sh deploy/openwrt/detect-lans.sh deploy/openwrt/detect-lans.test.sh deploy/openwrt/mkipk.sh deploy/openwrt/mkapk.sh \
	          deploy/openwrt/migrate-config.sh deploy/openwrt/migrate-config.test.sh \
	          deploy/openwrt/luci/luci-helper.sh deploy/openwrt/luci/luci-apply.sh deploy/openwrt/mibee-steward.init \
	          configs/config.example.yaml configs/agent.example.yaml \
	          agent-rs/deploy/openwrt/mibee-agent.init agent-rs/deploy/openwrt/agent-install.sh; do \
		if git show :$$f 2>/dev/null | grep -q $$(printf '\r'); then \
			echo "ERROR: CR byte in committed $$f — LuCI tparser yields 'unfinished string' (R68S #355)"; exit 1; \
		fi; \
	done; echo "-> no CR bytes in committed router sources"
	@for f in deploy/openwrt/install.sh deploy/openwrt/detect-lans.sh deploy/openwrt/detect-lans.test.sh deploy/openwrt/mkipk.sh deploy/openwrt/mkapk.sh \
	          deploy/openwrt/migrate-config.sh deploy/openwrt/migrate-config.test.sh \
	          deploy/openwrt/luci/luci-helper.sh deploy/openwrt/luci/luci-apply.sh deploy/openwrt/mibee-steward.init \
	          agent-rs/deploy/openwrt/mibee-agent.init agent-rs/deploy/openwrt/agent-install.sh; do \
		if ! git show :$$f 2>/dev/null | sh -n; then \
			echo "ERROR: sh -n failed on committed $$f"; exit 1; \
		fi; \
	done; echo "-> sh -n OK on committed router scripts"
	@for t in deploy/openwrt/detect-lans.test.sh deploy/openwrt/migrate-config.test.sh; do \
		echo "-> sh $$t"; \
		if ! sh $$t; then echo "ERROR: $$t failed"; exit 1; fi; \
	done; echo "-> router shell test harnesses OK"

# Build with the eBPF passive observer enabled (#537: self-contained — the
# bpf2go artifacts are generated on demand when absent, and the generation is
# guarded by the WITH_EBPF tag so a generated tree can never leak the ELF
# into default builds). Requires ONLY clang (>=14) on the build host — the
# program is CO-RE free (bpf/bpf_standalone.h), so no bpftool/kernel-BTF/
# libbpf headers. At runtime it needs Linux >= 6.6 (the TCX attach era)
# plus root or CAP_BPF/CAP_NET_ADMIN when scanner.ebpf.enabled is true;
# without those the observer degrades (Status + doctor show why), it never
# blocks active scanning.
build-with-ebpf: build-frontend
	@if [ ! -f internal/service/scannerv2/ebpf/tcingress_bpfel.go ]; then 		echo "bpf2go artifacts missing - generating (needs clang >= 14)"; 		GOFLAGS=$${GOFLAGS:-} go generate -tags WITH_EBPF ./internal/service/scannerv2/ebpf/; 	fi
	CGO_ENABLED=0 go build -tags WITH_EBPF -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/server/

# Build with the raw-frame LLDPDU listener enabled (needs CAP_NET_RAW at runtime;
# default build ships a no-op stub so it stays unprivileged).
build-with-lldp: build-frontend
	CGO_ENABLED=0 go build -tags WITH_LLDP -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/server/

# Build with the active ARP-sweep discovery source enabled (needs CAP_NET_RAW at
# runtime; default build ships a no-op stub so it stays unprivileged). Combine
# with LLDP/CDP via -tags WITH_ARPSCAN,WITH_LLDP,WITH_CDP.
build-with-arpscan: build-frontend
	CGO_ENABLED=0 go build -tags WITH_ARPSCAN -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/server/

# Build the "full" optional-capability variant — the same tag set the release
# pipeline ships as the -full artifacts (#502): LLDP + CDP frame listeners and
# the ARP sweep, all needing CAP_NET_RAW at runtime. WITH_EBPF stays separate
# (it requires the clang/bpf2go generation step, see build-with-ebpf).
build-full: build-frontend
	CGO_ENABLED=0 go build -tags WITH_LLDP,WITH_CDP,WITH_ARPSCAN -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/server/

clean:
	rm -rf $(BUILD_DIR) web/dist web/.svelte-kit
	cd bpf && $(MAKE) clean || true

test:
	go test ./...

# Coverage ratchet: `make coverage` produces a cross-package profile
# (-coverpkg attributes coverage from OTHER packages' tests too — a plain
# `go test -coverprofile` undercounts by ~10 points because it only credits a
# package's own tests). Generated/dev-only packages are excluded: internal/db
# (sqlc) and internal/apiclient (oapi-codegen) have their own CI drift gates,
# cmd/loadgen is a dev tool. `make coverage-gate` fails below the floor in
# scripts/coverage-floor.txt; `make coverage-bump` re-pins the floor to the
# current level after adding tests (floor only moves up).
# (pattern deliberately has no leading "/" — Git Bash's MSYS layer rewrites
# arguments that start with a slash into Windows paths and silently breaks it)
COVERAGE_PKGS = $(shell go list ./... | grep -vE '(internal/db|internal/apiclient|cmd/loadgen)$$' | tr '\n' ',' | sed 's/,$$//')
# CI passes RACE=-race for the same race-detector guarantee the old inline
# `go test -race` step had; local runs default to the faster non-race profile.
RACE?=

coverage:
	go test -count=1 $(RACE) -coverprofile=cover.out -covermode=atomic -coverpkg=$(COVERAGE_PKGS) ./...

coverage-gate:
	scripts/check-coverage.sh cover.out

coverage-bump:
	go tool cover -func=cover.out | awk '/^total:/ {sub(/%/, "", $NF); printf "%.1f\n", $$NF}' > scripts/coverage-floor.txt
	@echo "floor re-pinned to $$(cat scripts/coverage-floor.txt)%"

# agent-rs line-coverage ratchet (#559): same doctrine as the Go side, metric
# = lcov LF/LH (the closest analog of statement coverage). Requires
# cargo-llvm-cov (cargo install cargo-llvm-cov --locked) and the
# llvm-tools-preview rustup component.
coverage-agent-rs:
	cd agent-rs && (cargo llvm-cov lcov --locked --output-path lcov.info 2>/dev/null || cargo llvm-cov --lcov --locked --output-path lcov.info)

coverage-agent-rs-gate: coverage-agent-rs
	scripts/check-coverage-agent-rs.sh agent-rs/lcov.info

coverage-agent-rs-bump: coverage-agent-rs
	@awk -F: '/^LF:/ {f += $$2} /^LH:/ {h += $$2} END {if (f > 0) printf "%.1f\n", 100 * h / f; else exit 1}' agent-rs/lcov.info > agent-rs/coverage-floor.txt
	@echo "floor re-pinned to $$(cat agent-rs/coverage-floor.txt)%"
	@git diff --quiet agent-rs/coverage-floor.txt || echo "note: floor moved; commit agent-rs/coverage-floor.txt"


# opkg feed index (#563): turn the built .ipk packages (center + agent) into
# a self-contained feed directory dist/feed/arm64/ (Packages + Packages.gz +
# the packages). Host it on any static file server and routers subscribe via
# /etc/opkg/customfeeds.conf - see docs openwrt.md "Self-hosted opkg feed".
feed-index:
	@mkdir -p dist/feed/arm64
	scripts/make_opkg_feed.sh $(BUILD_DIR) dist/feed/arm64

dev:

	CGO_ENABLED=0 go run ./cmd/server/

migrate-up:
	@echo "Migrations run automatically on server startup via the embedded db/schema.sql (see db/embed.go). No manual step required."

# gen-api-go regenerates internal/apiclient/client.gen.go from
# docs/openapi.yaml (#274). The committed output is the source of truth for
# tooling/agent consumers; CI regenerates and fails on drift. Requires
# oapi-codegen (go run resolves it from go.mod via the tool dependency).
gen-api-go:
	cd internal/apiclient && go generate ./...

# gen-api-ts regenerates web/src/lib/api/schema.d.ts from docs/openapi.yaml
# (#274). Run inside web/ — CI regenerates and fails on drift.
gen-api-ts:
	cd web && npm run gen:api

# sync-fingerprints copies configs/fingerprints/*.yaml into the classify
# package's embed directory so they ship in the binary (//go:embed). Run this
# before building whenever fingerprint rules change. The configs/ dir is the
# source of truth; this target keeps the embed copy in sync.
sync-fingerprints:
	@mkdir -p internal/service/scannerv2/classify/fingerprint-assets
	@cp -v configs/fingerprints/*.yaml internal/service/scannerv2/classify/fingerprint-assets/
	@echo "fingerprints synced to embed dir"

# sync-device-types copies the device-type inference table (the DATA half of
# heuristicDeviceType) from its source-of-truth location under
# configs/fingerprints/device-types/ into the runner package dir, where it is
# picked up by //go:embed (Go embed cannot reference files outside the package
# dir, so a build-time copy is required). The source lives in a SUBDIRECTORY of
# configs/fingerprints/ so the fingerprint RuleClassifier's LoadFromDir (which
# scans top-level *.yaml and would reject this different schema) ignores it.
# All build-* targets depend on this. Run `make build` (not raw `go build`) so
# the sync happens; a stale copy under runner/ will silently use old keywords.
sync-device-types:
	@cp -v configs/fingerprints/device-types/device_types.yaml internal/service/scannerv2/runner/device_types.yaml
	@echo "device_types.yaml synced to runner embed dir"

# web-server-brands denylist: shared data layer read by BOTH stacks (the Go
# center embed and the Rust agent assets) - one source in configs/, so the
# two denylists can never drift again (they did while both were hardcoded:
# the Rust copy was missing "sdk").
sync-webserver-brands:
	@cp -v configs/fingerprints/web-server-brands.txt internal/service/scannerv2/web_server_brands.txt
	@cp -v configs/fingerprints/web-server-brands.txt agent-rs/crates/mibee-agent/assets/web_server_brands.txt
	@echo "web-server-brands.txt synced to both embeds"

# docs-changelog-sync regenerates the docs/en/changelog.md mirror from the
# root CHANGELOG.md and version-checks the hand-maintained Chinese translation
# (docs/zh/changelog.md) against it (#322). Run whenever CHANGELOG.md changes;
# the CI `docs` job runs the same script and fails on drift.
docs-changelog-sync:
	@./scripts/gen_changelog_mirror.sh

# sync-oui-curated copies the hand-maintained CC-BY-SA OUI table from configs/
# into the vendor package dir so //go:embed picks it up (Go embed cannot reach
# outside the package dir). The embedded table gives out-of-box vendor inference
# for common devices when scanner.oui_path is empty; the full IEEE set is an
# optional runtime download (scripts/fetch-oui.sh). All build-* targets depend
# on this. Run `make build` (not raw `go build`) so the sync happens; a stale
# copy under vendor/ will silently use old vendor mappings.
sync-oui-curated:
	@cp -v configs/oui-curated.txt internal/service/scannerv2/vendor/oui_curated.txt
	@echo "oui_curated.txt synced to vendor embed dir"

# sync-agent-rs-assets aligns the Rust agent's embedded copies (the THIRD
# copy in the tree) with the configs/ source of truth — same contract as the
# Go embed syncs above: configs/ is truth, the agent-rs assets are build-time
# copies (crates cannot include_str files outside their package dir).
sync-agent-rs-assets: sync-webserver-brands
	@cp -v configs/fingerprints/*.yaml agent-rs/crates/mibee-agent/assets/fingerprints/
	@cp -v configs/fingerprints/device-types/device_types.yaml agent-rs/crates/mibee-agent/assets/device_types.yaml
	@cp -v configs/oui-curated.txt agent-rs/crates/mibee-agent/assets/oui_curated.txt
	@echo "agent-rs assets synced"

# check-agent-rs-assets fails when the committed agent-rs copies drifted from
# configs/ (CI runs it; same guard class as the sqlc/apiclient drift checks).
check-agent-rs-assets:
	@ok=1; 	for f in configs/fingerprints/*.yaml; do 		b=$$(basename "$$f"); 		diff -q "$$f" "agent-rs/crates/mibee-agent/assets/fingerprints/$$b" >/dev/null || { echo "::error::agent-rs assets drift: $$b (run 'make sync-agent-rs-assets')"; ok=0; }; 	done; 	diff -q configs/fingerprints/device-types/device_types.yaml agent-rs/crates/mibee-agent/assets/device_types.yaml >/dev/null || { echo "::error::agent-rs assets drift: device_types.yaml (run 'make sync-agent-rs-assets')"; ok=0; }; 	diff -q configs/oui-curated.txt agent-rs/crates/mibee-agent/assets/oui_curated.txt >/dev/null || { echo "::error::agent-rs assets drift: oui_curated.txt (run 'make sync-agent-rs-assets')"; ok=0; }; 	 diff -q configs/fingerprints/web-server-brands.txt agent-rs/crates/mibee-agent/assets/web_server_brands.txt >/dev/null || { echo "::error::agent-rs assets drift: web_server_brands.txt (run 'make sync-agent-rs-assets')"; ok=0; }; 	diff -q configs/fingerprints/web-server-brands.txt internal/service/scannerv2/web_server_brands.txt >/dev/null || { echo "::error::Go embed drift: web_server_brands.txt (run 'make sync-webserver-brands')"; ok=0; }; 	[ $$ok -eq 1 ] && echo "agent-rs assets in sync"

# fpimport converts third-party fingerprint databases into the MiBee rule format.
# See cmd/fpimport/ and docs/fingerprint-spec.md for supported sources.
fpimport:
	@go run ./cmd/fpimport/ $(ARGS)

# ---- Docker targets -------------------------------------------------------
# Pick the network profile that matches your deployment intent. The scanner's
# ICMP/ARP/MAC discovery is network-namespace-sensitive — see docker-compose.yml
# header comment and docs/zh/deployment.md "Docker 网络模式选型".
#
# Recommended for real scanning: host profile (shares host netns, sees the LAN).
#   make docker-up            # = docker-up-host (builds + starts --profile host)
#
# Demo / UI-only: bridge profile (NAT'd, ICMP/ARP/MAC degraded).
#   make docker-up-bridge
#
# Container-as-LAN-device: macvlan profile (own LAN IP; set MIBEE_MACVLAN_*).
#   make docker-up-macvlan

# Default image = unprivileged (LLDP/CDP/eBPF compiled as stubs).
docker-build:
	docker compose --profile host build

# Privileged image variant — bakes in the raw-frame LLDP/CDP listeners and the
# eBPF TC observer. Still needs runtime caps (cap_add NET_RAW/NET_ADMIN/BPF).
docker-build-priv:
	BUILD_TAGS=WITH_LLDP,WITH_CDP,WITH_EBPF docker compose --profile host build

# Default: host profile (recommended). Builds first if needed.
docker-up: docker-build
	docker compose --profile host up -d

docker-up-host: docker-up

docker-up-bridge:
	docker compose --profile bridge up -d --build

docker-up-macvlan:
	docker compose --profile macvlan up -d --build

docker-down:
	docker compose --profile host down
	docker compose --profile bridge down
	docker compose --profile macvlan down

docker-logs:
	docker compose --profile host logs -f
