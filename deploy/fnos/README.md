# MiBee Steward — fnOS native package (non-Docker)

A native fnOS (`.fpk`) package that installs the center as a single static
binary (embedded SPA + SQLite), with no Docker dependency.

## Why native

- No Docker dependency at all: one static binary (`CGO_ENABLED=0`, embedded
  web UI) + SQLite — the fnOS app center manages the lifecycle directly.
- Small RAM idle footprint vs a full container stack.
- Installs/upgrades in seconds.

## Layout (fnpack native template)

```text
manifest               appname=mibee-steward, platform set by build.sh (arm/x86)
ICON.PNG ICON_256.PNG  generated from web/src/lib/assets/logo.svg
config/privilege       run-as: package (dedicated system user)
config/resource        {}
cmd/main               start/stop/status + first-boot config generation
app/bin/mibee-steward  the linux/<arch> static binary (built by build.sh)
app/ui/                desktop launcher (url type, opens :8080) + icons
```

First boot generates `${TRIM_PKGVAR}/config.yaml` (TRIM_PKGVAR =
`/vol1/@appdata/mibee-steward`) with: HTTP :8080, random jwt_secret, empty
admin password (the web UI's first-run screen creates it in the browser),
SQLite at `${TRIM_PKGVAR}/mibee.db`, uploads under the package data dir.
Edit the yaml + restart (stop+start) to customize — the full option set is
documented in `docs/{en,zh}/deployment.md`.

The desktop entry is `type: url` (opens the SPA in a browser tab at
`:8080`), so the normal JWT login applies; there is no fnOS gateway
single-sign-on integration for this app yet.

## ICMP probes need ping_group_range

ICMP probes (the mesh matrix legs, and any icmp-module target) use
unprivileged datagram ping sockets (pro-bing `SetPrivileged(false)`). fnOS
ships `net.ipv4.ping_group_range = 1 0` — disabled — so every ICMP probe
fails as the package user while TCP/DNS/HTTP probes work. The start script
runs `mibee-steward doctor` before launch and logs the report (including
this check) to `${TRIM_PKGVAR}/info.log`, so the condition is visible at
every start. Allow and persist it once per box:

```bash
echo 'net.ipv4.ping_group_range = 0 2147483647' > /etc/sysctl.d/99-mibee-ping.conf
sysctl -w net.ipv4.ping_group_range='0 2147483647'
```

No app restart needed; the setting is kernel-side and read at socket
creation.

## Build

`bash deploy/fnos/build.sh <version>` from the repo root: builds the SPA,
cross-compiles linux/<arch> with it embedded, and assembles the fnpack
project. Set `FNOS_ARCH=amd64` for x86_64 fnOS boxes (fnpack platform
`x86`). The assembled project lands in `out/mibee-steward-<arch>/`. The
final `fnpack build` step must run where `fnpack` is installed (on the
fnOS box itself or a build VM) — it just packs the assembled directory:

```bash
fnpack build -d deploy/fnos/out/mibee-steward
sudo appcenter-cli install-fpk <out>.fpk        # then: appcenter-cli start mibee-steward
```
