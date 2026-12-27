"""One disposable, private Synapse process. No secrets in command arguments."""
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="psina-matrix-") as root:
    os.chdir(root)
    if "options" not in globals():
        options = json.loads(sys.stdin.readline())
    Path("client.secret").write_text(options.pop("secret"), encoding="ascii")
    Path("authority.pem").write_text(options.pop("ca"), encoding="ascii")
    os.environ["SSL_CERT_FILE"] = str(Path("authority.pem").resolve())
    for name in list(os.environ):
        if name.lower().endswith("_proxy"):
            del os.environ[name]
    Path("homeserver.yaml").write_text(json.dumps(options), encoding="utf-8")
    cmd = [sys.executable, "-m", "synapse.app.homeserver", "-c", "homeserver.yaml"]
    subprocess.run(cmd + ["--generate-keys"], check=True)
    child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL)
    try:
        # Keep the parent end of the pipe open until all clients exit.
        sys.stdin.readline()
    finally:
        if child.poll() is None:
            child.send_signal(signal.SIGTERM)
        try:
            child.wait(timeout=12)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
