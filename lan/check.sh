#!/usr/bin/env bash
# Executed only in a fresh, disposable Ubuntu CI runner.
set -euo pipefail
umask 077
if ! PATH=/usr/local/bin:/usr/bin:/bin command -v cmake >/dev/null; then sudo apt-get update -qq && sudo apt-get install -y cmake; fi
command -v cmake
command -v google-chrome
cd "$RUNNER_TEMP/rehearsal/PSina-LAN"
ip=192.168.56.10
export SIX_CI_NS=1
sudo ip netns add pilotclient
cleanup() {
  if [[ -f session/operator.json ]]; then
    ./pilot.sh stop
    wait "$pid" || true
  fi
  sudo ip netns delete pilotclient || true
  sudo ip link delete pilotserver 2>/dev/null || true
}
trap cleanup EXIT
sudo ip link add pilotserver type veth peer name client0
sudo ip link set client0 netns pilotclient
sudo ip addr add "$ip/24" dev pilotserver
sudo ip link set pilotserver up
sudo ip -n pilotclient addr add 192.168.56.11/24 dev client0
sudo ip -n pilotclient link set client0 up
sudo ip -n pilotclient link set lo up
# Client Chrome and the Python probes connect by IP without /etc/hosts.
sudo mkdir -p /etc/netns/pilotclient
echo '127.0.0.1 localhost' | sudo tee /etc/netns/pilotclient/hosts >/dev/null
./pilot.sh plan "$ip" | jq -r .hostsLine | sudo tee -a /etc/hosts >/dev/null
./pilot.sh check "$ip"
if ./pilot.sh plan 0.0.0.0 >/dev/null 2>&1 || ./pilot.sh plan 203.0.113.1 >/dev/null 2>&1; then exit 1; fi
mode=start
if [[ ${1:-} == day ]]; then mode=day; fi
./pilot.sh "$mode" "$ip" &
pid=$!
for i in {1..180}; do
  test -s session/operator.json && break
  kill -0 "$pid" || { wait "$pid"; exit 1; }
  sleep 1
done
test -s session/operator.json
client() { sudo -n ip netns exec pilotclient runuser -u "$USER" -- "$@"; }
client python3 -I -B session/client/open.py "$ip" --check
client python3 -I -B session/client/pilot.py check --direct-ip --ip "$ip" --ca session/client/ca.pem
client curl --noproxy '*' -ksSf "https://$ip:8450/" --pinnedpubkey "sha256//$(jq -r .spki session/client/server.json)" | grep -q 'POTaskUHA'
if [[ $mode == day ]]; then
  client ./bin/node psina/lan/ci-login.mjs
fi
./pilot.sh stop
wait "$pid"
test ! -e session/operator.json
if [[ $mode == day ]]; then
  test ! -e session
  jq -e '.scenario == "pilot" and .success == true' psina/target/six-*.json
  echo 'PASS day start, client, login and stop'
  exit 0
fi
outcome=0
./pilot.sh outage "$ip" || outcome=1
./pilot.sh global "$ip" || outcome=1
test "$outcome" = 0
node --input-type=module <<'JS'
import assert from 'node:assert/strict'
import {readdirSync,readFileSync} from 'node:fs'
const reports=readdirSync('psina/target').filter(n=>/^six-\d+\.json$/.test(n)).map(n=>JSON.parse(readFileSync('psina/target/'+n)))
assert.deepEqual(reports.map(r=>r.scenario).sort(),['global-logout','outage','pilot'])
for(const r of reports){
  assert(r.success)
  assert.deepEqual(r.sha256,reports[0].sha256)
  assert.deepEqual(r.versions,JSON.parse(readFileSync('versions.json')))
  if(r.scenario!=='pilot'){
    assert(r.externalBrowser&&r.steps.some(s=>s.clients===5&&s.hosts===6))
  }
}
assert(reports.find(r=>r.scenario==='global-logout').steps.some(s=>s.clients===5&&s.receipts===6&&s.expected===6))
console.log('PASS operator, remote client, portal, 5 clients, outage, logout, 6 receipts')
JS
