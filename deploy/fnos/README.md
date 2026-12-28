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
wizard/install         install wizard (IPv6 opt-in switch, default off)
app/bin/mibee-steward  the linux/<arch> static binary (built by build.sh)
app/ui/                desktop launcher (unified-gateway iframe) + icons
```

First boot generates `${TRIM_PKGVAR}/config.yaml` (TRIM_PKGVAR =
`/vol1/@appdata/mibee-steward`) with: HTTP 0.0.0.0:8080 (IPv4 only), a second listener on
`${TRIM_APPDEST}/app.sock` (the fnOS unified gateway), random jwt_secret,
empty admin password (the web UI's first-run screen creates it in the
browser), SQLite at `${TRIM_PKGVAR}/mibee.db`, uploads under the package
data dir. Edit the yaml + restart (stop+start) to customize — the full
option set is documented in `docs/{en,zh}/deployment.md`.

### Public IPv6 (opt-in, default off)

Go's `net.Listen("tcp", "0.0.0.0:8080")` produces a dual-stack `[::]` socket
on Linux, which exposes the service on public IPv6. fnOS store review rejected
MiBeeNvr 0.17 for exactly this. The install wizard's **公网 IPv6 监听** switch
defaults to off: `cmd/main` exports `STEWARD_LISTEN_HOST=0.0.0.0` and the Go
service binds with `tcp4`. Turning the switch on exports `::` so the listener
becomes dual-stack. The release `.fpk` is signed with fnpack 1.3.4 using the
organization's fnOS developer certificate (unsigned packages are rejected by
the store).

### Desktop entry: unified gateway + SSO

`app/ui/config` registers a gateway iframe
(`gatewayPrefix=/app/mibee-steward`, `gatewaySocket=app.sock`). The fnOS
gateway validates the NAS session and forwards `/app/mibee-steward` to the
Unix socket with the user in `X-Trim-*` headers. Those headers are trusted
ONLY on that socket listener (cmd/server wraps just the socket with
`GatewayAuth`); on `:8080` they are ignored and the normal JWT login
applies.

The NAS **admin** signs in as the bootstrap Steward admin with no second
login. A non-admin fnOS user signs in only when their fnOS username matches
a NON-admin Steward account (a name collision with a Steward admin is
refused - no privilege escalation); everyone else, and direct `:8080`
access, gets the ordinary login page. The launch route mints a one-time
code and redirects the desktop iframe to the app's own
`:8080/login?sso=…`, and the SPA exchanges the code (single use, 90 s TTL)
for a normal session.

After the redirect the iframe shows the app's own `:8080` page from the NAS
origin (different port), so the config also allows framing by this NAS on
any port:

```yaml
server:
  unix_socket: "/vol1/@appcenter/mibee-steward/app.sock"
  frame_ancestors: ["http://{host}:*", "https://{host}:*"]
```

`{host}` is the request's hostname (port dropped), so the policy follows
whatever address you use and never admits an external origin. If the fnOS
desktop is served over HTTPS, embedding the plain-HTTP app is blocked as
mixed content by the browser: terminate TLS in front of `:8080` and set
`server.public_url` to that https URL (the SSO redirect then points there
instead of at the internal host:port), or open the app in a tab.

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

Without an imported developer certificate `fnpack build` fails with
"Developer certificate is not configured"; `fnpack build --nosign`
produces an unsigned package that the App Center's manual install still
accepts after the "unverified app" confirmation. Import a certificate with
`fnpack cert import -key developer.key -crt developer.crt` to sign
properly.
