#!/usr/bin/env bash
set -euo pipefail
if [[ $(id -u) == 0 ]]; then
  useradd -m -s /bin/bash pilot
  mkdir /opt/runtime
  tar -xzf /mnt/c/m21packages/python.tar.gz --strip-components=1 -C /opt/runtime
  exec runuser -u pilot -- bash /mnt/c/m21packages/setup.sh
fi
if [[ -x /opt/runtime/bin/python3 ]]; then
  packages=/mnt/c/m21packages
  python=/opt/runtime/bin/python3
else
  packages="$RUNNER_TEMP/m21packages"
  python=python3
fi
"$python" -m venv "$HOME/psina-synapse"
source "$HOME/psina-synapse/bin/activate"
python -m pip install -q --no-index --no-deps "$packages"/*.whl
python -m pip check
python -c 'from importlib.metadata import version; import synapse.app.homeserver; assert version("matrix-synapse") == "1.167.1"; print("Synapse",version("matrix-synapse"))'
