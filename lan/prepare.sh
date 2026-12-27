#!/usr/bin/env bash
# Run only on a fresh CI runner. Assemble without copying a checkout's credentials or Git hooks.
set -euo pipefail
base=$PWD
dest="$RUNNER_TEMP/PSina-LAN"
mkdir "$dest"
git clone --quiet --no-local --depth 50 "$base" "$dest/psina"
git -C "$dest/psina" remote remove origin
test "$(git -C "$dest/psina" rev-parse HEAD)" = "$GITHUB_SHA"
git -C "$dest/psina" diff --exit-code ccb3e6372ab0e0a936139588649ee8385984e5bf -- src migrations Cargo.toml Cargo.lock build.rs web
git -C "$dest/psina" diff --exit-code 45b39e5a1a807c52473dcf004ff3ce23a34bb7ac -- adapters examples/adapter examples/oidc
tar -xzf "$RUNNER_TEMP/binaries.tar.gz" -C "$dest"
cd "$dest"
cmp versions.json psina/lan/versions.json
node --input-type=module <<'JS'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
const versions=JSON.parse(readFileSync('versions.json'))
const refs=Object.fromEntries(readFileSync('revisions.txt','utf8').trim().split('\n').map(l=>l.split(' ')))
for(const [folder,pin] of Object.entries({potask:versions.POTaskUHA,smelt:versions.Smelter,shnir:versions.Shnir,'lode-joint':versions.Lode,sharilla:'796a624489bc07588d39d1f3be68f599ddf6693f'}))assert.equal(refs[folder],pin)
JS
test "$(git -C psina rev-parse HEAD:examples/lab-cert.rs)" = "$(git -C psina rev-parse "$(awk '$1=="psina" {print $2}' revisions.txt)":examples/lab-cert.rs)"
echo "fixture $GITHUB_SHA" >>revisions.txt
echo 'bb3dab1ba2c1d85d906680bab8ea53c1f757566d5e84dc0b150f8b0b451091ac  sharilla/sharilla' | sha256sum -c -
cp psina/lan/{pilot.sh,README.ru.md,open.py,pilot.py} .
chmod +x pilot.sh
test -z "$(git -C psina status --porcelain --untracked-files=no)"
# All tracked PSina objects are local. Never embed auth configuration in the delivery.
test -z "$(git -C psina remote)"
if git -C psina config --local --name-only --list | grep -Ei 'credential|url|extraheader'; then exit 1; fi
find . -type f ! -path './psina/.git/*' ! -path './SHA256SUMS' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
sha256sum --quiet -c SHA256SUMS
tar -cf - -C "$RUNNER_TEMP" PSina-LAN | gzip -1 > "$RUNNER_TEMP/PSina-LAN-Ubuntu24-x64.tar.gz"
cd "$RUNNER_TEMP"
sha256sum PSina-LAN-Ubuntu24-x64.tar.gz > PSina-LAN-Ubuntu24-x64.tar.gz.sha256
mkdir rehearsal
tar -xzf PSina-LAN-Ubuntu24-x64.tar.gz -C rehearsal
