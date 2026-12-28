"""Download verified Linux wheels. Keep dependency resolution out of the pilot."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json
import os
import subprocess

root = Path(os.environ["RUNNER_TEMP"]) / "m21packages"
root.mkdir()
packages = json.loads(Path(__file__).with_name("wheels.json").read_text(encoding="utf-8"))
if any(not (p["file"].endswith(".whl") and Path(p["file"]).name == p["file"]
           and p["url"].startswith("https://files.pythonhosted.org/packages/")) for p in packages):
    raise ValueError("filename")
if os.name == "nt":
    debian = "https://deb.debian.org/debian/dists/trixie/main/installer-amd64/20250803+deb13u8/images/netboot/debian-installer/amd64/"
    packages.extend([
        {"file": "libc.deb", "sha256": "b59b0625cd1a791375d40dab23a4d5d3d0641e3d0a773501becdc3725b7f99cf",
         "url": "https://deb.debian.org/debian/pool/main/g/glibc/libc6_2.41-12+deb13u5_amd64.deb"},
        {"file": "libstdc.deb", "sha256": "ab1fa05837aa7a92aae748fd07a18a35f7d18bb4a71c4724fe2bbf0e32089de0",
         "url": "https://deb.debian.org/debian/pool/main/g/gcc-14/libstdc++6_14.2.0-19_amd64.deb"},
        {"file": "linux", "sha256": "14159c607ad9762133db41e479dafecde1d6a5fe715a8d65d292a3262e4b6bed", "url": debian+"linux"},
        {"file": "initrd.gz", "sha256": "8931fe75c6fefc90009f833afd6bb52d10e6f30d9723664eeee5f4258a7eabc3", "url": debian+"initrd.gz"}])
    packages.append({"file": "python.tar.gz", "sha256": "482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad",
        "url": "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.12.16%2B20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"})

def fetch(row):
    filename = row["file"]
    dest = root / filename
    subprocess.run(["curl", "-fsSL", "--proto", "=https", "--retry", "3", "--max-time", "90",
                    "-o", str(dest), row["url"]], check=True)
    if sha256(dest.read_bytes()).hexdigest() != row["sha256"]:
        raise ValueError(filename)

with ThreadPoolExecutor(8) as pool:
    list(pool.map(fetch, packages))
print("Verified packages", len(packages))
