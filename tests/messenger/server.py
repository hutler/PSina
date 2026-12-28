"""One disposable, private Synapse process. No secrets in command arguments."""
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path


def stop(service):
    if service.poll() is None:
        service.send_signal(signal.SIGTERM)
    try:
        service.wait(timeout=12)
    except subprocess.TimeoutExpired:
        service.kill()
        service.wait()


def digest(directory):
    import hashlib
    result = hashlib.sha256()
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise RuntimeError("unexpected link")
        if path.is_file():
            result.update(path.relative_to(directory).as_posix().encode() + b"\0")
            result.update(hashlib.sha256(path.read_bytes()).digest())
    return result.hexdigest()


def capture(directory):
    import shutil
    import sqlite3
    from contextlib import closing
    directory.mkdir()
    # Both synthetic browsers have stopped. Use the SQLite backup API so
    # the snapshot includes committed state in the WAL.
    with closing(sqlite3.connect("file:lab.db?mode=ro", uri=True)) as source, \
            closing(sqlite3.connect(directory / "lab.db")) as target:
        source.backup(target)
        if target.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise RuntimeError("bad database")
    for filename in ["homeserver.yaml", "signing.key", "client.secret", "authority.pem"]:
        shutil.copyfile(filename, directory / filename)
    if Path("media").is_dir():
        shutil.copytree("media", directory / "media", symlinks=True)
    else:
        (directory / "media").mkdir()
    return digest(directory)


def recover(snapshot, destination, expected):
    import shutil
    import sqlite3
    from contextlib import closing
    if digest(snapshot) != expected:
        raise RuntimeError("stale snapshot")
    shutil.copytree(snapshot, destination)
    if digest(destination) != expected:
        raise RuntimeError("corrupt restore")
    # Keep devices and tokens for a real negative test behind the fence.
    # Do not let the restored service reuse backed-up one-time keys.
    with closing(sqlite3.connect(destination / "lab.db")) as db:
        db.execute("DELETE FROM e2e_one_time_keys_json")
        db.commit()
        if db.execute("SELECT COUNT(*) FROM e2e_one_time_keys_json").fetchone()[0]:
            raise RuntimeError("one time key replay")


os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="psina-matrix-") as root:
    os.chdir(root)
    if "options" not in globals():
        options = json.loads(sys.stdin.readline())
    recovery = options.pop("psina_chat_recovery", False)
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
        if recovery:
            # Test control never shares stdout with Synapse logs. The Linux
            # guest uses the private, already connected boot channel.
            if "control_channel" in globals():
                reply = control_channel.sendall
            else:
                replies = os.fdopen(3, "wb", buffering=0)
                reply = replies.write
            snapshot = Path(root) / "before"
            destination = Path(root) / "after"
            if sys.stdin.readline() != "snapshot\n":
                raise RuntimeError("snapshot cancelled")
            expected = capture(snapshot)
            reply(("snapshot " + expected + "\n").encode())
            if sys.stdin.readline() != "restore " + expected + "\n":
                raise RuntimeError("restore cancelled")
            stop(child)
            recover(snapshot, destination, expected)
            os.environ["SSL_CERT_FILE"] = str(destination / "authority.pem")
            child = subprocess.Popen(cmd, cwd=destination, stdin=subprocess.DEVNULL)
            reply(("restore " + expected + "\n").encode())
        # Keep the parent end of the pipe open until all clients exit.
        sys.stdin.readline()
    finally:
        stop(child)
