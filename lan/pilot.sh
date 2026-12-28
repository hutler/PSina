#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
base=$PWD
test "$(id -u)" != 0 || { echo 'Run as an ordinary Linux user.' >&2; exit 1; }
export PATH="$base/bin:/usr/local/bin:/usr/bin:/bin"
unset NODE_OPTIONS NODE_PATH CARGO_TARGET_DIR GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
export SIX_SESSION="$base/session"
case "${1:-}" in
  plan) exec node psina/lan/profile.mjs plan "$2";;
  login) test -t 1 || { echo 'Local operator terminal required'; exit 1; }
    exec node --input-type=module -e 'import {totp} from "./psina/scripts/account-lab.mjs";import {readFileSync} from "node:fs";const a=JSON.parse(readFileSync("session/operator.json"));console.log("Login",a.login,"Password",a.password,"OTP",totp(a.seed),"seconds",30-Math.floor(Date.now()/1000)%30)' ;;
  stop) test -f session/operator.json && touch session/stop; exit;;
  day|start|check|outage|global) ;;
  *) echo 'Usage: ./pilot.sh {plan|check|start|day} PRIVATE_IPV4  or  ./pilot.sh {login|stop}';exit 2;;
esac
test "$(uname -m)" = x86_64
grep -qx 'ID=ubuntu' /etc/os-release
grep -qx 'VERSION_ID="24.04"' /etc/os-release
sha256sum --quiet -c SHA256SUMS
for tool in git openssl cmake g++ make tar; do command -v "$tool" >/dev/null || { echo "Missing $tool"; exit 1; };done
export SIX_LAN_IP="${2:?Private IPv4 required}"
node psina/lan/profile.mjs server "$SIX_LAN_IP"
if [[ $1 == check ]]; then exit 0; fi
if [[ $1 == start || $1 == day ]]; then
  export SIX_WINDOW="$1"
  export SIX_EXIT=pilot
  mkdir "$SIX_SESSION" || { echo 'The session directory already exists. Check for an active session.'; exit 1; }
  trap 'rm -f -- session/operator.json session/stop session/client/server.json session/client/ca.pem session/client/open.py session/client/pilot.py; rmdir session/client session 2>/dev/null || true' EXIT
else
  export SIX_EXIT="$1"
  export SMELTER_CHROME="$(command -v google-chrome)"
  test -x "$SMELTER_CHROME"
fi
export SMELTER_M10_TIDE=1 SMELTER_M10_JOINT=1 SMELTER_PLAYWRIGHT="$base/browser"
export SMELTER_ROOT="$base/smelt" SHNIR_ROOT="$base/shnir" LODE_BIN="$base/lode"
export POTASK_ROOT="$base/potask" SHARILLA_ROOT="$base/sharilla" SHARILLA_BINARY="$base/sharilla/sharilla"
export TMPDIR="$base/tmp"
mkdir -p "$TMPDIR"
(cd psina && node scripts/test-six.mjs)
