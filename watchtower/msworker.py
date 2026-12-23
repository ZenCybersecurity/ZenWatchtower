"""Dedicated wtcollect account. Only this process tree can read the application credentials."""

import json
import os
import queue
import selectors
import shutil
import socketserver
import subprocess
import threading
import time
from pathlib import Path

from azure.direct import Direct

from .core import ROOT, encode
from .mswire import LIMIT, SOCKET, SourceError


class Worker:
    def __init__(self):
        self.proc = None

    def close(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait()
            self.proc.stdin.close()
            self.proc.stdout.close()
            self.proc = None

    def exchange(self, job):
        try:
            if not self.proc or self.proc.poll() is not None:
                self.close()
                self.proc = subprocess.Popen(
                    [
                        shutil.which("pwsh") or "/usr/bin/pwsh",
                        "-NoLogo",
                        "-NoProfile",
                        "-NonInteractive",
                        "-File",
                        str(ROOT / "collectors/Direct.ps1"),
                    ],
                    env=dict(
                        PATH="/usr/bin:/bin",
                        LANG="C.UTF-8",
                        HOME=os.environ.get("HOME", "/tmp"),
                        POWERSHELL_TELEMETRY_OPTOUT="1",
                        POWERSHELL_UPDATECHECK="Off",
                        DOTNET_EnableDiagnostics="0",
                    ),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            self.proc.stdin.write((encode(job) + "\n").encode())
            self.proc.stdin.flush()
            with selectors.DefaultSelector() as sel:
                sel.register(self.proc.stdout, selectors.EVENT_READ)
                if not sel.select(85):
                    raise SourceError("timeout")
            raw = self.proc.stdout.readline(LIMIT + 1)
            if not raw.endswith(b"\n"):
                raise SourceError("oversize")
            resp = json.loads(raw)
        except Exception:
            self.close()
            raise SourceError("pwsh") from None
        if "error" in resp:
            raise SourceError(resp["error"])
        return resp["data"]


class Pool:
    def __init__(self, profile):
        self.apps = profile["apps"]
        self.tenant = profile["tenant"]
        self.workers = queue.Queue()
        for _ in range(4):
            self.workers.put(Worker())
        self.hold = {}

    def call(self, api, url, p, role):
        if self.hold.get((role, api), 0) > time.monotonic():
            raise SourceError("backoff")
        worker = self.workers.get(timeout=15)
        try:
            return worker.exchange(
                dict(api=api, url=url, body=p, app=self.apps[role], tenant=self.tenant)
            )
        except SourceError as e:
            if str(e) in ("429", "503"):
                self.hold[role, api] = time.monotonic() + 65
            raise
        finally:
            self.workers.put(worker)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        try:
            raw_request = self.rfile.readline(4097)
            if not raw_request.endswith(b"\n") or len(raw_request) > 4096:
                raise SourceError("request-size")
            req = json.loads(raw_request)
            result = self.server.provider.run(req)
            raw = encode({"data": result}).encode()
            if len(raw) > LIMIT - 1:
                raise SourceError(
                    "split"
                    if req["op"] in ("logs", "edr", "sentinel", "signins", "audits")
                    else "oversize"
                )
        except Exception as e:
            raw = encode(
                {
                    "error": str(e)
                    if isinstance(e, SourceError)
                    else "invalid-source-or-response"
                }
            ).encode()
        self.wfile.write(raw + b"\n")


class Service(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    slots = threading.BoundedSemaphore(10)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        super().process_request(request, address)

    def process_request_thread(self, *args):
        try:
            super().process_request_thread(*args)
        finally:
            self.slots.release()

    def handle_error(self, *args):
        pass


def main():
    profile = json.loads(
        (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "ms.json").read_bytes()
    )
    os.umask(0o077)
    Path(SOCKET).unlink(missing_ok=True)
    with Service(SOCKET, Handler) as server:
        server.provider = Direct(profile, Pool(profile).call)
        os.chmod(SOCKET, 0o660)
        server.serve_forever()


if __name__ == "__main__":
    main()
