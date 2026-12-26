#!/bin/bash
# GitHub-hosted CI. The runner only builds the medium and runs an unprivileged QEMU.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux && ${RUNNER_ARCH:-} == X64 ]]
[[ ${RUNNER_TEMP:-} == /* && $EUID -ne 0 ]]
medium=$RUNNER_TEMP/a09-medium
vm=$(mktemp -d "$RUNNER_TEMP/a09-linux.XXXXXXXX")
trap 'rm -rf -- "$vm"' EXIT
cp "$(command -v node)" "$medium/node"
cp scripts/test-install.mjs target/debug/examples/lab-cert "$medium/"
touch "$medium/runner-only"
mkdir "$vm/seed"
tar -cf "$vm/seed/stage.tar" -C "$medium" .
cp scripts/reboot/linux-guest.sh "$vm/seed/user-data"
printf 'instance-id: psina-a09\nlocal-hostname: psina-a09\n' > "$vm/seed/meta-data"
printf 'version: 2\nethernets: {}\n' > "$vm/seed/network-config"
genisoimage -quiet -rock -joliet -volid cidata -output "$vm/seed.iso" "$vm/seed"

image=noble-server-cloudimg-amd64.img
(
  cd "$vm"
  for file in SHA256SUMS SHA256SUMS.gpg "$image"; do
    curl -fsS --retry 4 --max-time 300 "https://cloud-images.ubuntu.com/noble/current/$file" -o "$file"
  done
  gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SHA256SUMS.gpg SHA256SUMS
  awk -v img="$image" '$2 == "*"img || $2 == img {print $1 "  " img}' SHA256SUMS > image.sha256
  sha256sum --strict -c image.sha256
  qemu-img create -f qcow2 -F qcow2 -b "$image" guest.qcow2 12G
  truncate -s 4M report.raw
)
if [[ -c /dev/kvm && ! -w /dev/kvm ]]; then
  sudo setfacl -m "u:$(id -u):rw" /dev/kvm || true
fi
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  engine=kvm
  accel=(-accel kvm -cpu host)
else
  engine=tcg
  accel=(-accel tcg,thread=multi -cpu max)
fi
echo "Offline Ubuntu guest using $engine"
# QEMU keeps the same disk over the guest reset. No network backend, host
# filesystem sharing, QMP, guest agent or host reboot commands.
rc=0
timeout --kill-after=30s 38m qemu-system-x86_64 \
  -machine pc "${accel[@]}" -m 4096 -smp 2 -nic none \
  -display none -monitor none -serial file:"$vm/boot.log" -device virtio-rng-pci \
  -smbios type=1,serial=PSina-A09-QEMU \
  -drive file="$vm/guest.qcow2",if=virtio,format=qcow2 \
  -drive file="$vm/report.raw",if=virtio,format=raw \
  -drive file="$vm/seed.iso",media=cdrom,format=raw,readonly=on &
guest=$!
# Classify early failures without emitting any raw console or service output.
for ((i=0; i<90; i++)); do
  [[ $(stat -c %b "$vm/report.raw") == 0 ]] || break
  kill -0 "$guest" 2>/dev/null || break
  if [[ $engine == kvm && $i -ge 35 ]] || grep -aq 'cloud-init.*finished at' "$vm/boot.log" 2>/dev/null; then
    for event in 'Linux version' 'cloud-init' 'NoCloud' 'login:' 'Kernel panic' 'FAILED' 'emergency mode' 'PSina-A09'; do
      if grep -aiq "$event" "$vm/boot.log"; then echo "Boot milestone: $event"; fi
    done
    kill "$guest" 2>/dev/null || true
    break
  fi
  sleep 5
done
wait "$guest" || rc=$?
node scripts/reboot/linux-report.mjs "$vm" "$medium" "$engine" "$rc" "$RUNNER_TEMP/a09-linux-report.json"
