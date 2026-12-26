#!/bin/bash
# Host-side only. Windows setup, service operations and power control stay inside QEMU.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${AUTHORIZED:-} == true && ${RUNNER_OS:-} == Linux ]]
[[ ${RUNNER_ARCH:-} == X64 && ${RUNNER_TEMP:-} == /* && $RUNNER_TEMP != / && $EUID -ne 0 ]]
[[ ${NODE_VERSION:-} =~ ^v24\.[0-9]+\.[0-9]+$ && ${NODE_SHA256:-} =~ ^[0-9a-f]{64}$ ]]
umask 077
stage=$RUNNER_TEMP/a09-transfer
vm=$(mktemp -d "$RUNNER_TEMP/a09-windows.XXXXXXXX")
trap 'rm -rf -- "$vm"' EXIT
mkdir "$vm/seed"
get() {
  curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --retry 3 --max-time 1200 "$@"
}
# The binary must match both the Windows runner and the Node release checksums.
get "https://nodejs.org/dist/$NODE_VERSION/SHASUMS256.txt" -o "$vm/node-sha"
awk -v sha="$NODE_SHA256" '$2=="win-x64/node.exe" && $1==sha {ok=1} END{exit !ok}' "$vm/node-sha"
get "https://nodejs.org/dist/$NODE_VERSION/win-x64/node.exe" -o "$stage/node.exe"
echo "$NODE_SHA256  $stage/node.exe" | sha256sum --strict -c -
node scripts/reboot/windows-media.mjs "$vm"
touch "$stage/runtime.txt"
for dir in "$stage" "$stage/delivery/bin" "$stage/delivery/postgres/bin"; do
  # Surface CRT dependencies before boot. An application-local DLL is available
  # to the executable even on a fresh Server Core installation.
  runtime=$(find "$dir" -maxdepth 1 \( -iname '*.exe' -o -iname '*.dll' \) -print0 |
    xargs -0 objdump -p | awk '/DLL Name:/ && tolower($3) ~ /^(vcruntime|msvcp|concrt)14.*\.dll$/ {print tolower($3)}' | sort -u)
  for dll in $runtime; do
    [[ $dll =~ ^[a-z0-9_]+\.dll$ ]]
    if [[ -z $(find "$dir" -maxdepth 1 -iname "$dll") ]]; then
      echo "Windows guest may require system runtime $dll for $(basename "$dir")"
      echo "$dll" >> "$stage/runtime.txt"
    else
      echo "Application-local runtime: $dll"
    fi
  done
done
if [[ -s $stage/runtime.txt ]]; then
  [[ $RUNTIME_SHA256 =~ ^[0-9a-f]{64}$ ]]
  get https://aka.ms/vs/17/release/vc_redist.x64.exe -o "$stage/vc_redist.x64.exe"
  echo "$RUNTIME_SHA256  $stage/vc_redist.x64.exe" | sha256sum --strict -c -
fi
tar -cf "$vm/seed/stage.tar" -C "$stage" .
genisoimage -quiet -rock -joliet -volid PSINA09 -output "$vm/seed.iso" "$vm/seed"
rm -- "$vm/seed/Autounattend.xml" "$vm/seed/stage.tar"
# Official Windows Server 2022 Evaluation, English x64. No host mount or extraction.
url='https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US'
final=$(get "$url" -o "$vm/windows.iso" -w '%{url_effective}')
[[ $final =~ ^https://[a-zA-Z0-9.-]+\.microsoft\.com/ && $(stat -c %s "$vm/windows.iso") -gt 3000000000 ]] ||
  { echo 'Evaluation ISO unavailable from Microsoft'; exit 1; }
sha256sum "$vm/windows.iso" | cut -d' ' -f1 > "$vm/windows.sha256"
df -h "$vm"
qemu-img create -f qcow2 "$vm/os.qcow2" 40G
if [[ -c /dev/kvm && ! -w /dev/kvm ]]; then
  sudo setfacl -m "u:$(id -u):rw" /dev/kvm || true
fi
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  engine=kvm
  accel=(-accel kvm -cpu host)
  limit=30m
  observe_by=720
else
  engine=tcg
  accel=(-accel tcg,thread=multi -cpu max)
  limit=125m
  observe_by=4200
fi
echo "Isolated Windows Server Core guest using $engine"
serial=$(cat "$vm/serial")
uuid=$(cat "$vm/uuid")
[[ $uuid =~ ^[0-9a-f-]{36}$ ]]
[[ $serial =~ ^A09-[a-f0-9]{24}$ ]]
# One disk and two read-only CDs, using the inbox IDE driver. The DVD boots
# only once. The same QEMU process stays alive across Setup and A09 resets.
rc=0
timeout --kill-after=30s "$limit" qemu-system-x86_64 \
  -machine pc "${accel[@]}" -m 4096 -smp 2,sockets=1,cores=2 \
  -nic none -monitor unix:"$vm/console",server=on,wait=off -display none -serial file:"$vm/evidence.serial" \
  -uuid "$uuid" -smbios type=1,manufacturer=PSina,product="$serial",serial="$serial" \
  -rtc base=localtime -boot order=c,once=d \
  -drive file="$vm/os.qcow2",if=ide,index=0,format=qcow2,discard=unmap \
  -drive file="$vm/windows.iso",if=ide,index=2,media=cdrom,format=raw,readonly=on \
  -drive file="$vm/seed.iso",if=ide,index=3,media=cdrom,format=raw,readonly=on &
pid=$!
start=$SECONDS
previous=none
while kill -0 "$pid" 2>/dev/null; do
  sleep 15
  kill -0 "$pid" 2>/dev/null || break
  state=$(grep -aoE '^A09 (specialize|setupcomplete|launching|prepare|schedule|observe|before-boot|runtime-installed|awaiting-reboot|after-boot|report|failed)' "$vm/evidence.serial" | tail -1 || true)
  state=${state:-setup}
  elapsed=$((SECONDS-start))
  if [[ $state != "$previous" || $((elapsed/15%8)) == 0 ]]; then
    echo "guest=$state elapsed=${elapsed}s diskMiB=$(du -m "$vm/os.qcow2" | cut -f1) serialBytes=$(stat -c %s "$vm/evidence.serial")"
    previous=$state
    if ! grep -aq '^A09 before-boot' "$vm/evidence.serial"; then
      # Only classify static setup UI states. Never emit the OCR text or screen.
      python3 - "$vm" <<'PY' || true
import os, socket, subprocess, sys, time
vm=sys.argv[1]
path=vm+'/setup.ppm'
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(4)
    s.connect(vm+'/console')
    s.sendall(('screendump '+path+'\n').encode())
    time.sleep(1)
if os.path.exists(path):
    text=subprocess.run(['tesseract',path,'stdout','--psm','11'],capture_output=True,timeout=10).stdout.lower()
    os.unlink(path)
    for label in ('unattend','answer file','failed','error','setup','windows','partition','language',
                  'getting ready','specialize','password','administrator','restart','unexpected',
                  'boot','driver','disk','license','install','product key','cannot','could not','ctrl'):
        if label.encode() in text: print('Setup screen:',label)
PY
    fi
  fi
  if [[ $state == 'A09 failed' ]] ||
    { ((elapsed >= observe_by)) && ! grep -aq '^A09 before-boot' "$vm/evidence.serial"; }; then
    echo 'Stopping disposable QEMU process after guest failure or setup deadline'
    kill -TERM "$pid" 2>/dev/null || true
    break
  fi
done
wait "$pid" || rc=$?
node scripts/reboot/windows-report.mjs "$vm" "$stage" "$engine" "$rc" "$RUNNER_TEMP/a09-windows-report.json"
