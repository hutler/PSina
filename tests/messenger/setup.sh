#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if [[ $(id -u) == 0 ]]; then
  apt-get -o Acquire::Retries=3 -qq update
  apt-get -qq install --no-install-recommends -y ca-certificates python3-venv
  useradd -m -s /bin/bash pilot
  exec runuser -u pilot -- bash -s < "$0"
fi
python3 -m venv "$HOME/psina-synapse"
source "$HOME/psina-synapse/bin/activate"
python -m pip download --only-binary=:all: --no-deps -q -d "$HOME/psina-synapse" matrix-synapse==1.167.1
cd "$HOME/psina-synapse"
wheel=matrix_synapse-1.167.1-cp311-abi3-manylinux_2_28_x86_64.whl
echo "3d7afd2cd64990e86aac6c26b1f4619a721192801725cf7bf0389ef0ed9a23b3  $wheel" | sha256sum --check
python -m pip install -q --only-binary=:all: "./$wheel[oidc]" 'authlib==1.9.1'
python -m pip check
python -c 'from importlib.metadata import version; import synapse.app.homeserver; assert version("matrix-synapse") == "1.167.1"; print("Synapse",version("matrix-synapse"))'
python -m pip freeze --all | sort
