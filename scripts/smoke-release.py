"""Read the embedded guides over stdio from an installed release, outside the checkout."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Timer


root = Path(__file__).resolve().parents[1]
version, *command = sys.argv[1:]
meta = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "release-smoke", "version": version},
    "io.modelcontextprotocol/clientCapabilities": {},
}

with tempfile.TemporaryDirectory() as work:
    actual = subprocess.check_output([*command, "--version"], cwd=work, text=True, timeout=90)
    if actual.strip() not in (f"tmux-mcp-rs {version}", f"tmux-mcp-rs.exe {version}"):
        sys.exit(f"Unexpected version: {actual!r}")

    with subprocess.Popen(command, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
        timeout = Timer(60, server.kill)
        timeout.start()
        try:
            for index, name in enumerate(("tmux-via-mcp", "tmux-buffer-explorer"), 1):
                uri = f"skill://{name}/SKILL.md"
                request = {
                    "jsonrpc": "2.0", "id": index, "method": "resources/read",
                    "params": {"uri": uri, "_meta": meta},
                }
                server.stdin.write(json.dumps(request).encode() + b"\n")
                server.stdin.flush()
                for line in server.stdout:
                    reply = json.loads(line)
                    if reply.get("id") == index:
                        break
                else:
                    sys.exit(f"Server closed before responding to {uri}")
                if "error" in reply:
                    sys.exit(f"{uri}: {reply['error']}")
                item, = reply["result"]["contents"]
                expected = (root / "skills" / name / "SKILL.md").read_bytes()
                if item["uri"] != uri or item["text"].encode() != expected:
                    sys.exit(f"Embedded guide differs from checkout: {uri}")
                print(f"Verified {uri}")
        finally:
            server.stdin.close()
            server.wait()
            timeout.cancel()
            if server.returncode:
                sys.exit(f"Server exited with status {server.returncode}")
