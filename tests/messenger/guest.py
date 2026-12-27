"""Run a private homeserver inside the test guest. Forward TLS bytes unchanged."""
import asyncio
import json
import os
from pathlib import Path
import runpy
import socket
import sys
import threading
from urllib.parse import urlsplit

os.setgroups([])
os.setgid(65534)
os.setuid(65534)
control = int(next(v.split("=")[1] for v in Path("/proc/cmdline").read_text().split() if v.startswith("pilot.port=")))
channel = socket.create_connection(("10.0.2.2", control), timeout=10)
channel.settimeout(None)
channel.sendall(b"pilot-ready\n")
sys.stdin = channel.makefile("r")
options = json.loads(sys.stdin.readline())
port = urlsplit(options["oidc_providers"][0]["issuer"]).port
options["listeners"][0]["bind_addresses"] = ["10.0.2.15"]

async def pump(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()

async def relay(reader, writer):
    upstream, downstream = await asyncio.open_connection("10.0.2.2", port)
    await asyncio.gather(pump(reader, downstream), pump(upstream, writer))

async def serve():
    server = await asyncio.start_server(relay, "127.0.0.4", port)
    await server.serve_forever()

# Start the relay before Synapse performs discovery.
threading.Thread(target=asyncio.run, args=(serve(),), daemon=True).start()
runpy.run_path("/server.py", init_globals={"options": options, "control_channel": channel})
