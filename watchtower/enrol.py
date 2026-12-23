"""Private host console only. JSON input is metadata, never a secret file."""

import base64
import datetime as dt
import getpass
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization.pkcs12 import (
    load_key_and_certificates,
)

from azure.direct import public, uid

DEST = Path("/etc/watchtower/ms.cred")


def validate(cfg):
    if set(cfg) != {
        "tenant",
        "subscriptions",
        "workspaces",
        "graph_events",
        "sentinel",
        "mcp_workspace",
        "apps",
    }:
        raise ValueError("profile fields")
    cfg["tenant"] = uid(cfg["tenant"])
    for k in ("subscriptions", "workspaces", "sentinel"):
        if not isinstance(cfg[k], list) or len(cfg[k]) > 100:
            raise ValueError("scope")
        cfg[k] = sorted({uid(x) for x in cfg[k]})
    if type(cfg["graph_events"]) is not bool:
        raise ValueError("graph_events")
    if cfg["mcp_workspace"]:
        cfg["mcp_workspace"] = uid(cfg["mcp_workspace"])
    if not set(cfg["sentinel"]) <= set(cfg["workspaces"]):
        raise ValueError("Sentinel scope")
    apps = cfg["apps"]
    if not apps or set(apps) - {"azure", "identity", "security"}:
        raise ValueError("apps")
    if cfg["graph_events"] and "identity" not in apps:
        raise ValueError("identity")
    if (
        cfg["subscriptions"]
        and "azure" not in apps
        or cfg["workspaces"]
        and not cfg["subscriptions"]
    ):
        raise ValueError("azure")
    if not cfg["workspaces"] and not cfg["graph_events"] and "security" not in apps:
        raise ValueError("no event source")
    for a in apps.values():
        if set(a) != {"id", "mode"} or a["mode"] not in ("secret", "certificate"):
            raise ValueError("app fields")
        a["id"] = uid(a["id"])
    if len({x["id"] for x in apps.values()}) != len(apps):
        raise ValueError("Use separate registrations per role")
    return cfg


def credential(a):
    if a["mode"] == "secret":
        value = getpass.getpass("Client secret: ")
        if not value or len(value) > 4096:
            raise ValueError("secret")
        a.update(
            secret=value,
            expires=int(
                dt.datetime.strptime(
                    input("Expiry UTC YYYY-MM-DD HH:MM: "), "%Y-%m-%d %H:%M"
                )
                .replace(tzinfo=dt.timezone.utc)
                .timestamp()
            ),
        )
    else:
        path = Path(input("Encrypted PFX on protected local storage: "))
        meta = path.lstat()
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid != 0
            or meta.st_mode & 0o077
            or meta.st_size > 131072
        ):
            raise ValueError("Use a root-only PFX")
        password = getpass.getpass("PFX password: ")
        if not password:
            raise ValueError("password")
        data = path.read_bytes()
        key, cert, _ = load_key_and_certificates(data, password.encode())
        if (
            not isinstance(key, RSAPrivateKey)
            or key.key_size < 2048
            or not cert
            or cert.not_valid_before_utc.timestamp() > time.time()
        ):
            raise ValueError("RSA certificate")
        a.update(
            pfx=base64.b64encode(data).decode(),
            password=password,
            expires=int(cert.not_valid_after_utc.timestamp()),
        )
    if a["expires"] <= time.time():
        raise ValueError("expired")


def main():
    if os.getuid() != 0 or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit("Private root console required")
    os.umask(0o077)
    cfg = validate(json.loads(Path(sys.argv[1]).read_text()))
    print(json.dumps(cfg, indent=2))
    if input("Confirm tenant by entering its ID: ").strip() != cfg["tenant"]:
        raise SystemExit("cancelled")
    if (
        DEST.exists()
        and input("Replace existing Microsoft credentials? Type REPLACE: ") != "REPLACE"
    ):
        raise SystemExit("cancelled")
    for role, app in cfg["apps"].items():
        print(role, app["id"])
        credential(app)
    with tempfile.TemporaryDirectory(dir=DEST.parent) as tmp:
        dest = Path(tmp) / "new.cred"
        subprocess.run(
            [
                "systemd-creds",
                "encrypt",
                "--name=ms.json",
                "--with-key=host",
                "-",
                str(dest),
            ],
            input=json.dumps(cfg).encode(),
            check=True,
        )
        dest.chmod(0o600)
        dest.replace(DEST)
    print(
        "Enrolled",
        public(cfg)["binding"],
        ". Restart watchtower-ms when unlocked. Rebind after scope changes.",
    )


if __name__ == "__main__":
    main()
