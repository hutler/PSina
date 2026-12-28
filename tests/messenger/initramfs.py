"""Assemble a RAM-only Linux guest locally on a Windows Actions runner."""
import gzip
import os
from pathlib import Path
import stat
import subprocess
import io
import tarfile
import zipfile

root = Path(os.environ["RUNNER_TEMP"]) / "m21packages"
n = 0
dirs = set()

def entry(path, mode, body=b""):
    global n
    if "/" in path:
        parent = path.rsplit("/", 1)[0]
        if parent not in dirs:
            dirs.add(parent)
            entry(parent, stat.S_IFDIR | 0o755)
    n += 1
    name = path.encode() + b"\0"
    fields = (n, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(name), 0)
    header = b"070701" + b"".join(b"%08x" % f for f in fields) + name
    out.write(header + bytes(-len(header) % 4) + body + bytes(-len(body) % 4))

# Preserve the Debian initrd's BusyBox, dynamic loader and matching NIC drivers.
# Do not launch the installer. Only /pilot runs as PID 1.
with (root / "initrd.gz").open("ab") as stream:
    stream.write(bytes(-stream.tell() % 4))
    with gzip.GzipFile(fileobj=stream, mode="wb", compresslevel=1) as out:
        for deb in root.glob("*.deb"):
            data = subprocess.check_output(["tar.exe", "-xOf", str(deb), "data.tar.xz"])
            with tarfile.open(fileobj=io.BytesIO(data), mode="r|xz") as libs:
                for f in libs:
                    name = f.name.split("/")[-1]
                    if f.isfile() and name in ("libutil.so.1", "libanl.so.1"):
                        entry("extra/" + name, stat.S_IFREG | 0o755, libs.extractfile(f).read())
                    if f.isfile() and name.startswith("libstdc++.so.6."):
                        entry("extra/libstdc++.so.6", stat.S_IFREG | 0o755, libs.extractfile(f).read())
        with tarfile.open(root / "python.tar.gz", "r|gz") as src:
            for f in src:
                if f.isfile():
                    entry(f.name, stat.S_IFREG | f.mode, src.extractfile(f).read())
                elif f.issym():
                    entry(f.name, stat.S_IFLNK | 0o777, f.linkname.encode())
        for wheel in sorted(root.glob("*.whl")):
            with zipfile.ZipFile(wheel) as src:
                for f in src.infolist():
                    if f.is_dir():
                        continue
                    assert ".." not in f.filename.split("/") and not f.filename.startswith("/")
                    entry("wheels/" + f.filename, stat.S_IFREG | 0o644, src.read(f))
        for filename in ["server.py", "guest.py", "pilot"]:
            entry(filename, stat.S_IFREG | 0o755, Path(__file__).with_name(filename).read_bytes().replace(b"\r\n", b"\n"))
        entry("TRAILER!!!", 0)
