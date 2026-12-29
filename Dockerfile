# MiBee Steward Dockerfile — multi-stage, CGO-free.
#
# Network-probe capabilities are governed at RUNTIME (docker compose cap_add /
# network_mode), not at build time. The default build is unprivileged and ships
# raw-frame LLDP/CDP + eBPF as no-op stubs (see internal/service/scannerv2/
# discovery/*_stub.go and scannerv2/ebpf/observer_stub.go). To bake the real
# privileged probes in, pass BUILD_TAGS at build time, e.g.:
#     docker compose --profile host build --build-arg BUILD_TAGS=WITH_LLDP,WITH_CDP,WITH_EBPF
# Runtime caps (cap_add: [NET_RAW,NET_ADMIN] / [BPF]) must still be granted.

# Selects which stage supplies /mibee-steward to the runtime image:
#   builder  (default) = build frontend + Go from source
#   prebuilt           = copy the native cross-built release binary (no QEMU)
ARG BINARY_STAGE=builder

# Stage 1: Frontend build (SvelteKit SPA)
FROM node:26-alpine AS frontend
WORKDIR /app/web
# Allow overriding the npm registry for builds behind a slow/restricted network
# (e.g. registry.npmmirror.com in CN). Defaults to the official registry.
ARG NPM_REGISTRY=https://registry.npmjs.org
# legacy_peer_deps via env (openapi-typescript peers typescript ^5.x while
# this project uses TS6 — verified working; host builds pin it in web/.npmrc.
# Env here because `npm config set` would rewrite a copied .npmrc, #274).
ARG NPM_REGISTRY=https://registry.npmjs.org
COPY web/package.json web/package-lock.json* ./
RUN NPM_CONFIG_REGISTRY="${NPM_REGISTRY}" npm_config_legacy_peer_deps=true npm ci
COPY web/ .
# Vite + SvelteKit SSR-compile can exceed node's default heap on larger apps.
# Raise to 4GB: the Identity v1 governance panel pushed the Docker build past
# the former 2GB ceiling. NOTE: the build host needs >=4GB RAM (swap alone won't
# save a heap that grows faster than the kernel can page). On memory-starved
# VMs, build the frontend outside docker (make build-frontend) and copy web/dist
# in, or build on a beefier machine and push the image.
ENV NODE_OPTIONS="--max-old-space-size=4096"
RUN npm run build

# Stage 2: Backend build (Go binary)
FROM golang:1.27-alpine AS builder
WORKDIR /app
# Default empty = unprivileged build (LLDP/CDP/eBPF compiled as stubs).
# Override via --build-arg BUILD_TAGS=WITH_LLDP,WITH_CDP,WITH_EBPF for the
# privileged variant; runtime caps must still be granted by the orchestrator.
ARG BUILD_TAGS=""
# Allow overriding the Go module proxy for builds behind a restricted network
# (e.g. https://goproxy.cn in CN). Defaults to the official proxy.
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=frontend /app/web/dist ./web/dist/
RUN CGO_ENABLED=0 GOOS=linux go build -tags "${BUILD_TAGS}" -ldflags="-s -w" -o /mibee-steward ./cmd/server/

# Stage 2.5: Prebuilt release binary (native cross-build, no QEMU compile).
# The release workflow passes BINARY_STAGE=prebuilt + BINARY=<arch binary> so
# the frontend/Go build stages are skipped entirely — compiling Vite 8 / SvelteKit
# under QEMU arm64 stalled the multi-arch release build for >1h.
FROM alpine:3.25 AS prebuilt
ARG BINARY=mibee-steward-linux-amd64
COPY ${BINARY} /mibee-steward

# Stage 2.6: Resolve the binary stage (BuildKit does not support variable
# expansion in COPY --from; FROM with a global ARG is the documented workaround).
FROM ${BINARY_STAGE} AS binary_source

# Stage 3: Runtime image
FROM alpine:3.25 AS runtime-base
# Runtime dependencies only. `apk upgrade` pulls the latest patched Alpine
# packages at build time, so a release image is never stale relative to the
# floating base tag. curl is deliberately absent: the healthcheck uses busybox
# wget, and dropping curl removes its whole CVE-prone dependency chain
# (brotli, nghttp2, ...).
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata libcap

# Create non-root user
RUN addgroup -S mibee && adduser -S mibee -G mibee
WORKDIR /app
EXPOSE 8080
# Runtime contract used by Compose/Helm: config is mounted at
# /app/configs/config.yaml and authoritative state is mounted at /data.
# Pre-create both directories for the non-root user (first-run config generation
# writes /app/configs when no file is mounted).
RUN mkdir -p /app/configs /data && chown -R mibee:mibee /app/configs /data
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://localhost:8080/api/v1/health || exit 1

# Stage 4: Final runtime. Default BINARY_STAGE=builder keeps plain
# `docker build .` (and CI's docker-build job) identical to before; release
# builds override it with BINARY_STAGE=prebuilt.
FROM runtime-base AS runtime
COPY --from=binary_source /mibee-steward /usr/local/bin/mibee-steward

# Grant the binary file capabilities so a NON-ROOT process can open raw sockets
# (AF_PACKET for LLDP/CDP, privileged ICMP). This only takes effect when the
# container's bounding set already contains the cap — i.e. compose granted it
# via `cap_add: [NET_RAW, NET_ADMIN]`. Without that runtime grant the file cap
# is inert but, worse, exec() refuses to run a setcap binary if a granted file
# cap is NOT in the process bounding set — that breaks the default bridge image.
# So SETCAP is opt-in via build arg; default OFF for the unprivileged image.
# Build the privileged variant with: --build-arg SETCAP=1
ARG SETCAP=0
RUN if [ "${SETCAP}" = "1" ]; then \
        setcap 'cap_net_raw,cap_net_admin+ep' /usr/local/bin/mibee-steward; \
    fi

USER mibee
CMD ["mibee-steward", "-config", "/app/configs/config.yaml"]
