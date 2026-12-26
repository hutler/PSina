#!/bin/bash
# This is NoCloud user-data, never a host-side setup command.
set -Eeuo pipefail
[[ $(id -u) == 0 && -b /dev/vdb && -b /dev/sr0 ]]
[[ $(cat /sys/class/dmi/id/product_serial) == PSina-A09-QEMU ]]
[[ $(blockdev --getsize64 /dev/vdb) == 4194304 ]]
umask 077
stage=/opt/a09
progress=guest
report() {
  printf '%s\n' "$1" > /dev/vdb
  sync
}
failed() {
  trap - ERR
  report "{\"failure\":\"$progress\"}"
  systemctl --no-block poweroff
  exit 1
}
trap failed ERR
report '{"failure":"guest"}'
source /etc/os-release
interfaces=(/sys/class/net/*)
[[ $ID == ubuntu && $VERSION_ID == 24.04 && $(uname -m) == x86_64 ]]
[[ ${#interfaces[@]} == 1 && ${interfaces[0]} == /sys/class/net/lo ]]
run_phase() {
  progress=$1
  report "{\"failure\":\"$progress\"}"
  cd "$stage"
  if ! ./node test-install.mjs "$stage" --disposable-github-vm "$1" > "$1.log" 2>&1; then
    # Forward only a test code, never stdout/stderr from either service.
    code=$(sed -nE 's/^.*"failure":"([a-z0-9_]{1,100})".*$/\1/p' "$1.log" | tail -1)
    if [[ -n $code ]]; then progress=$code; fi
    failed
  fi
}
case ${1:-} in
  '')
    progress=stage
    mkdir -m 700 "$stage"
    mount -o ro,nosuid,nodev,noexec /dev/sr0 /mnt
    tar --no-same-owner -xf /mnt/stage.tar -C "$stage"
    install -m 0700 /mnt/user-data "$stage/linux-guest.sh"
    umount /mnt
    progress=certificate
    "$stage/lab-cert" "$stage/tls"
    run_phase before-boot
    progress=prepare_observer
    # Ordering only. The observer never pulls in the two services it verifies.
    cat >/etc/systemd/system/a09-observe.service <<'UNIT'
[Unit]
Description=Verify PSina after a guest reboot
After=psina-app.service psina-db.service

[Service]
Type=oneshot
ExecStart=/opt/a09/linux-guest.sh after-boot
TimeoutStartSec=20min

[Install]
WantedBy=multi-user.target
UNIT
    chmod 0644 /etc/systemd/system/a09-observe.service
    systemctl daemon-reload
    systemctl enable a09-observe.service
    report '{"failure":"awaiting_second_boot"}'
    # Allow cloud-final to finish its per-instance stage first.
    systemd-run --on-active=10s --unit=a09-reboot /usr/bin/systemctl --no-block reboot
    ;;
  after-boot)
    run_phase after-boot
    progress=export
    report "$(cat "$stage/evidence/report.json")"
    systemctl --no-block poweroff
    ;;
  *) failed ;;
esac
