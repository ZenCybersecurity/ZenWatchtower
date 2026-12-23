"""Nonprivileged commissioning supervisor. No arbitrary commands from the web."""

import os
import subprocess
import sys
import time

from .core import now, save
from .vault import DATA, config


def launch(action):
    return subprocess.Popen(
        [sys.executable, "-B", "-m", "watchtower", action],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
    )


def main():
    os.umask(0o077)
    req = DATA / "plan.request"
    info = DATA / "plan.status"
    active = DATA / "active.json"
    proc = planning = None
    stamp = None
    last = started = 0
    while True:
        t = now()
        if planning and (planning.poll() is not None or t - started > 2700):
            if planning.poll() is None:
                planning.kill()
                planning.wait()
            save(
                info,
                {
                    "state": "Candidate ready"
                    if planning.returncode == 0
                    else "Probe failed. Verify local PowerShell collectors, profile and permissions with wt plan.",
                    "at": t,
                },
            )
            planning = None
        if not planning and req.exists():
            req.unlink()
            (DATA / "candidate.json").unlink(missing_ok=True)
            planning = launch("plan")
            started = t
            save(
                info, {"state": "Probing sources. Refresh to see the result.", "at": t}
            )
        if active.exists():
            current = (active.stat().st_mtime_ns, config()["workers"])
            if current != stamp and proc and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=30)
            if (not proc or proc.poll() is not None) and t - last > 8:
                proc = launch("run")
                stamp = current
                last = t
        time.sleep(3)


if __name__ == "__main__":
    main()
