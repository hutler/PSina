#!/usr/bin/env bash
set -euo pipefail
python3 -m venv "$HOME/psina-synapse"
source "$HOME/psina-synapse/bin/activate"
python -m pip install -q --no-index --no-deps "$RUNNER_TEMP"/m21packages/*.whl
python -m pip check
python -c 'from importlib.metadata import version; import synapse.app.homeserver; assert version("matrix-synapse") == "1.167.1"; print("Synapse",version("matrix-synapse"))'
