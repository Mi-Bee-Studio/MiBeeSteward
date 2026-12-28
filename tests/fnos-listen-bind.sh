#!/usr/bin/env bash
# Regression test for the fnOS native package IPv4-only bind wiring.
#
# fnOS store review rejected MiBeeNvr 0.17 because the package exposed the
# public IPv6 wildcard on its listeners. Go's net.Listen("tcp", "0.0.0.0:8080")
# upgrades to a dual-stack [::] socket on Linux, so the fnOS package pins the
# host via STEWARD_LISTEN_HOST + tcp4 by default and exposes a wizard switch
# for opting into dual-stack. This test drives the real lifecycle script with
# a stubbed binary and asserts the generated config and exported env for each
# wizard value.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MAIN="$ROOT/deploy/fnos/cmd/main"
WIZARD="$ROOT/deploy/fnos/wizard/install"
BUILD="$ROOT/deploy/fnos/build.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }

# --- 1. Wizard must declare an IPv6 switch defaulting to off (string). -------
python3 - "$WIZARD" <<'PY'
import json, sys
steps = json.load(open(sys.argv[1], encoding="utf-8-sig"))
items = [item for step in steps for item in step.get("items", [])]
matches = [item for item in items if item.get("field") == "wizard_ipv6"]
if not matches:
    raise SystemExit("wizard/install has no wizard_ipv6 field")
item = matches[0]
if item.get("type") != "switch":
    raise SystemExit(f"wizard_ipv6 has unsupported control type {item.get('type')!r}")
# fnpack's schema validates initValue as a STRING (a JSON boolean fails build).
init = item.get("initValue")
if not isinstance(init, str) or init.lower() not in ("false", "0", "off"):
    raise SystemExit(f"wizard_ipv6 must default to off as a string, got initValue={init!r}")
PY

grep -Fq 'wizard/install' "$BUILD" || fail "build.sh does not copy wizard/install"

# --- 2. cmd/main must generate the pinned host and export the env var. -------
run_start() { # run_start <wizard value> <tmp dir>
  local ipv6="$1" tmp="$2" cfg env_out out
  mkdir -p "$tmp/app/cmd" "$tmp/app/bin" "$tmp/pkgvar" "$tmp/appdest"
  cp "$MAIN" "$tmp/app/cmd/main"
  chmod +x "$tmp/app/cmd/main"
  env_out="$tmp/listen_host.txt"
  cat > "$tmp/app/bin/mibee-steward" <<'STUB'
#!/usr/bin/env bash
if [ "$1" = "doctor" ]; then exit 0; fi
if [ "$1" = "-config" ]; then
  printf '%s' "${STEWARD_LISTEN_HOST:-}" > "$STUB_ENV_OUT"
  cat "$2" > "$STUB_CFG_OUT"
fi
exit 0
STUB
  chmod +x "$tmp/app/bin/mibee-steward"

  local env_args=(
    "TRIM_PKGVAR=$tmp/pkgvar"
    "TRIM_APPDEST=$tmp/appdest"
    "STUB_ENV_OUT=$env_out"
    "STUB_CFG_OUT=$tmp/generated_config.yaml"
  )
  [ -n "$ipv6" ] && env_args+=("wizard_ipv6=$ipv6")
  env "${env_args[@]}" bash "$tmp/app/cmd/main" start >/dev/null 2>&1 \
    || fail "cmd/main start exited non-zero (wizard_ipv6=${ipv6:-<unset>})"

  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -f "$tmp/generated_config.yaml" ] && [ -f "$env_out" ] && break
    sleep 0.1
  done
  [ -f "$tmp/generated_config.yaml" ] || fail "generated config missing (wizard_ipv6=${ipv6:-<unset>})"
  [ -f "$env_out" ] || fail "STEWARD_LISTEN_HOST not exported (wizard_ipv6=${ipv6:-<unset>})"
  cfg="$(cat "$tmp/generated_config.yaml")"
  out="$(cat "$env_out")"
  env "${env_args[@]}" bash "$tmp/app/cmd/main" stop >/dev/null 2>&1 || true
  printf 'HOST=%s\nCFG=%s\n' "$out" "$cfg"
}

assert_host() { # assert_host <wizard value> <expected host>
  local ipv6="$1" want="$2" tmp result
  tmp="$(mktemp -d)"
  result="$(run_start "$ipv6" "$tmp")"
  rm -rf "$tmp"
  grep -Fxq "HOST=$want" <<<"$result" \
    || fail "wizard_ipv6=${ipv6:-<unset>}: expected STEWARD_LISTEN_HOST=$want, got: $result"
  grep -Fq "host: \"$want\"" <<<"$result" \
    || fail "wizard_ipv6=${ipv6:-<unset>}: expected config host \"$want\", got: $result"
}

assert_host "" "0.0.0.0"     # upgrade path: no wizard value -> IPv4 only
assert_host "0" "0.0.0.0"   # explicitly off
assert_host "false" "0.0.0.0" # switch serialized as boolean string
assert_host "1" "::"        # opted in
assert_host "true" "::"     # switch serialized as boolean string

echo "fnos-listen-bind: OK"
