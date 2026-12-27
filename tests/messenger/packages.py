"""Download verified Linux wheels outside WSL. Keep dependency resolution out of the pilot."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json
import os
import subprocess

root = Path("C:/m21packages") if os.name == "nt" else Path(os.environ["RUNNER_TEMP"]) / "m21packages"
root.mkdir()
packages = json.loads(Path(__file__).with_name("wheels.json").read_text(encoding="utf-8"))
if os.name == "nt":
    packages.append({"file": "python.tar.gz", "sha256": "482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad",
        "url": "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.12.16%2B20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"})

def fetch(row):
    filename = row["file"]
    if not (filename == "python.tar.gz" or (filename.endswith(".whl") and Path(filename).name == filename
            and row["url"].startswith("https://files.pythonhosted.org/packages/"))):
        raise ValueError("filename")
    dest = root / filename
    subprocess.run(["curl", "-fsSL", "--proto", "=https", "--retry", "3", "--max-time", "90",
                    "-o", str(dest), row["url"]], check=True)
    if sha256(dest.read_bytes()).hexdigest() != row["sha256"]:
        raise ValueError(filename)

with ThreadPoolExecutor(8) as pool:
    list(pool.map(fetch, packages))
print("Verified packages", len(packages))
if os.name == "nt":
    (root / "setup.sh").write_bytes(Path(__file__).with_name("setup.sh").read_bytes().replace(b"\r\n", b"\n"))
