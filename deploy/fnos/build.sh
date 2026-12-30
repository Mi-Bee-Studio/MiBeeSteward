#!/usr/bin/env bash
# Assemble the fnOS native fpk project for MiBee Steward. Run from repo root:
#   bash deploy/fnos/build.sh [version]                  (default FNOS_ARCH=arm64)
#   FNOS_ARCH=amd64 bash deploy/fnos/build.sh [version]  (x86 fnOS boxes)
# Produces deploy/fnos/out/mibee-steward-<arch>/ ready for `fnpack build`
# (run fnpack where it is installed — on the fnOS box itself, or the official
# linux-amd64 binary in CI).
#
# The center binary embeds the SPA via //go:embed all:dist (web/embed.go), so
# web/dist must exist BEFORE `go build` — this script builds it (npm ci +
# npm run build) unless SKIP_WEB_BUILD=1 (CI passes the prebuilt artifact).
set -euo pipefail

VERSION="${1:-0.0.0}"
# Target architecture: "arm64" (fnOS platform=arm — aarch64 NAS) or "amd64"
# (fnOS platform=x86). fnpack accepts platform values x86 / arm / loongarch /
# risc-v / all.
ARCH="${FNOS_ARCH:-arm64}"
case "${ARCH}" in
  arm64) FN_PLATFORM="arm" ;;
  amd64) FN_PLATFORM="x86" ;;
  *) echo "unsupported FNOS_ARCH (want arm64|amd64)" >&2; exit 2 ;;
esac
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="${ROOT}/deploy/fnos"
OUT="${HERE}/out/mibee-steward-${ARCH}"

cd "${ROOT}"

if [ "${SKIP_WEB_BUILD:-0}" != "1" ]; then
  echo "==> building web UI"
  ( cd web && npm ci --no-audit --no-fund && npm run build )
fi
[ -f web/dist/index.html ] || { echo "ERROR: web/dist/index.html missing (set SKIP_WEB_BUILD=1 only when it was prebuilt)" >&2; exit 1; }

echo "==> cross-compiling linux/${ARCH} static binary (fnOS platform=${FN_PLATFORM})"
mkdir -p "${OUT}/app/bin"
EXTRA_LDFLAGS=""
if [ -n "${AGENT_MANIFEST_PUBLIC_KEY:-}" ]; then
  EXTRA_LDFLAGS=" -X mibee-steward/internal/agentupdate.BuiltinPublicKey=${AGENT_MANIFEST_PUBLIC_KEY}"
fi
CGO_ENABLED=0 GOOS=linux GOARCH=${ARCH} \
  go build -trimpath -ldflags "-s -w -X mibee-steward/internal/version.Version=${VERSION}${EXTRA_LDFLAGS}" \
  -o "${OUT}/app/bin/mibee-steward" ./cmd/server/

echo "==> assembling fnpack project"
mkdir -p "${OUT}/app/ui/images" "${OUT}/config" "${OUT}/cmd" "${OUT}/wizard"
cp "${HERE}/manifest" "${OUT}/manifest"
# sed patterns are spacing-agnostic ([[:space:]]*): the literal-space form
# silently missed the platform line in the sibling projects (off by one
# space) and both arch packages shipped platform=arm.
sed -i -E "s/^version[[:space:]]*=.*/version               = ${VERSION}/" "${OUT}/manifest"
sed -i -E "s/^platform[[:space:]]*=.*/platform              = ${FN_PLATFORM}/" "${OUT}/manifest"
grep -E "^(version|platform)" "${OUT}/manifest"
cp "${HERE}/cmd/main" "${OUT}/cmd/main"
chmod +x "${OUT}/cmd/main"
bash -n "${OUT}/cmd/main"   # never pack a broken start script
for hook in install_init install_callback uninstall_init uninstall_callback \
            upgrade_init upgrade_callback config_init config_callback; do
  printf '#!/bin/bash\nexit 0\n' > "${OUT}/cmd/${hook}"
  chmod +x "${OUT}/cmd/${hook}"
done
cp "${HERE}/config/privilege" "${HERE}/config/resource" "${OUT}/config/"
cp "${HERE}/wizard/install" "${OUT}/wizard/install"
cp "${HERE}/app/ui/config" "${OUT}/app/ui/config"
cp "${HERE}/ICON.PNG" "${HERE}/ICON_256.PNG" "${OUT}/"
cp "${HERE}/app/ui/images/icon_64.png" \
   "${HERE}/app/ui/images/icon_256.png" "${OUT}/app/ui/images/"

echo "==> project assembled at ${OUT}"
echo "    next (where fnpack exists): fnpack build -d ${OUT}"
