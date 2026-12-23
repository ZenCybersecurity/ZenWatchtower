"""Private on-host collector socket. No authentication material in this protocol."""

import json
import socket

from .core import encode

SOCKET = "/run/watchtower-ms/direct.sock"
LIMIT = 32_000_000


class SourceError(Exception):
    pass


def transport(cfg, request):
    payload = dict(request, tenant=cfg["tenant"], binding=cfg.get("binding", ""))
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(150 if request["op"] != "profile" else 3)
            s.connect(SOCKET)
            s.sendall((encode(payload) + "\n").encode())
            with s.makefile("rb") as f:
                line = f.readline(LIMIT + 1)
                if len(line) > LIMIT or not line.endswith(b"\n"):
                    raise SourceError("incomplete")
                obj = json.loads(line)
    except (OSError, ValueError) as e:
        raise SourceError("collector-unavailable") from e
    if "error" in obj:
        raise SourceError(obj["error"])
    return obj["data"]
