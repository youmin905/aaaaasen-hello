"""Encrypt hello.py and build a Poetry wheel.

  python pack.py              # this OS: abi3 wheel for CPython 3.8–3.12
  python pack.py id <wheel>   # identify watermark
  python pack.py retag <path> # rewrite wheel tag to cp38-abi3 (file or directory)
"""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HELLO = ROOT / "hello.py"
PAYLOAD_H = ROOT / "payload.h"
CUSTOMERS = ROOT / "customers.json"
OP_HALT, OP_PRINT, OP_RET = 0x00, 0x01, 0x02


def hello_text() -> str:
    tree = ast.parse(HELLO.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "print"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            return node.args[0].value
    raise SystemExit("hello.py must contain print(\"...\")")


def vm_image() -> bytes:
    msg = hello_text().encode("utf-8")
    code = bytes([OP_PRINT]) + struct.pack("<H", len(msg)) + msg + bytes([OP_RET])
    prefix = 4 + 2 + 2 + 8 + 4
    return b"PKVM" + struct.pack("<HH", 1, 1) + struct.pack("<HHI", 1, 0, prefix) + struct.pack("<I", len(code)) + code


def _xor(data: bytes, mask: bytes) -> bytes:
    return bytes(d ^ mask[i % len(mask)] for i, d in enumerate(data))


def _c_array(name: str, data: bytes) -> str:
    body = ", ".join(f"0x{b:02x}" for b in data)
    return f"static const unsigned char {name}[{len(data)}] = {{ {body} }};\n"


def encrypt_payload(customer: str) -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    image = vm_image()
    wtm = hashlib.sha256(f"mypkg-wtm:{customer}".encode()).digest()[:16]
    bid = "PKB-" + hashlib.sha256(f"{customer}|{time.time_ns()}".encode()).hexdigest()[:12]
    key_plain = secrets.token_bytes(32)
    key = hashlib.sha256(b"mypkg-kdf-v1" + key_plain + wtm).digest()
    nonce = secrets.token_bytes(12)
    blob = nonce + AESGCM(key).encrypt(nonce, image, b"mypkg-aad-v1")
    integ = hmac.new(hashlib.sha256(key + b"intg").digest(), blob, hashlib.sha256).digest()
    key_mask, wtm_mask = secrets.token_bytes(32), secrets.token_bytes(16)
    PAYLOAD_H.write_text(
        "\n".join(
            [
                "#ifndef PAYLOAD_H",
                "#define PAYLOAD_H",
                f"#define PAYLOAD_BLOB_LEN {len(blob)}",
                f'#define MYPKG_BUILD_ID "{bid}"',
                "",
                _c_array("PAYLOAD_BLOB", blob),
                _c_array("KEY_MASK", key_mask),
                _c_array("KEY_ENC", _xor(key_plain, key_mask)),
                _c_array("WATERMARK_MASK", wtm_mask),
                _c_array("WATERMARK_ENC", _xor(wtm, wtm_mask)),
                _c_array("INTEGRITY_HMAC", integ),
                "#endif",
                "",
            ]
        ),
        encoding="utf-8",
    )
    rec = {}
    if CUSTOMERS.is_file():
        rec = json.loads(CUSTOMERS.read_text(encoding="utf-8"))
    rec[bid] = {"customer": customer, "watermark_hex": wtm.hex()}
    CUSTOMERS.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    print("encrypted", HELLO.name, "->", PAYLOAD_H.name, "id", bid)


def strip_wheel(path: Path) -> None:
    tmp = path.with_suffix(".tmp.whl")
    changed = False
    with zipfile.ZipFile(path, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for item in zin.infolist():
            name = item.filename.replace("\\", "/")
            if name.endswith(".py") and ".dist-info/" not in name:
                changed = True
                continue
            zout.writestr(item, zin.read(item.filename))
    if changed:
        os.replace(tmp, path)
    elif tmp.exists():
        tmp.unlink()


def _wheel_record_hash(data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
    return "sha256=" + digest


def retag_abi3(path: Path) -> Path:
    """Rewrite a platform wheel so pip accepts it on CPython 3.8–3.12."""
    path = path.resolve()
    stem = path.name[:-4]
    parts = stem.split("-")
    if len(parts) < 5 or not path.name.endswith(".whl"):
        raise SystemExit(f"not a wheel filename: {path.name}")
    name, version, python, abi, plat = parts[0], parts[1], parts[-3], parts[-2], parts[-1]
    dest = path.with_name(f"{name}-{version}-cp38-abi3-{plat}.whl")
    if python == "cp38" and abi == "abi3":
        return path

    records = []
    tmp = path.with_suffix(".abi3.whl")
    with zipfile.ZipFile(path, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for item in zin.infolist():
            filename = item.filename.replace("\\", "/")
            if filename.endswith("/RECORD") or filename.endswith("RECORD"):
                continue
            data = zin.read(item.filename)
            if filename.endswith("/WHEEL") or filename.endswith("WHEEL"):
                lines = []
                for line in data.decode("utf-8").splitlines():
                    if line.startswith("Tag:"):
                        lines.append(f"Tag: cp38-abi3-{plat}")
                    else:
                        lines.append(line)
                data = ("\n".join(lines) + "\n").encode("utf-8")
            elif filename.endswith("METADATA"):
                text = re.sub(
                    r"Requires-Python:.*",
                    "Requires-Python: >=3.8,<3.13",
                    data.decode("utf-8"),
                    count=1,
                )
                data = text.encode("utf-8")
            zout.writestr(item, data)
            records.append(f"{filename},{_wheel_record_hash(data)},{len(data)}")
        record_name = f"{name}-{version}.dist-info/RECORD"
        record_body = "\n".join(records + [f"{record_name},,", ""])
        zout.writestr(record_name, record_body)

    if dest.exists() and dest.resolve() != tmp.resolve():
        dest.unlink()
    os.replace(tmp, dest)
    if dest.resolve() != path.resolve() and path.exists():
        path.unlink()
    print("retag", dest.name)
    return dest


def retag_path(target: Path) -> None:
    if target.is_dir():
        wheels = sorted(target.glob("*.whl"))
        if not wheels:
            raise SystemExit(f"no wheels in {target}")
        for wheel in wheels:
            retag_abi3(wheel)
        return
    retag_abi3(target)


def identify(path: Path) -> None:
    rec = json.loads(CUSTOMERS.read_text(encoding="utf-8")) if CUSTOMERS.is_file() else {}
    blob = path.read_bytes()
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as zf:
            blob = b"".join(zf.read(n) for n in zf.namelist())
    ids = list(dict.fromkeys(re.findall(r"PKB-[0-9a-f]{12}", blob.decode("latin-1", "ignore"))))
    print(json.dumps([{"build_id": i, **rec.get(i, {"customer": "(unknown)"})} for i in ids], indent=2))


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "id":
        identify(Path(sys.argv[2]))
        return
    if len(sys.argv) > 1 and sys.argv[1] == "retag":
        retag_path(Path(sys.argv[2]))
        return
    customer = os.environ.get("MYPKG_CUSTOMER", "default-dev")
    for junk in ("build", "dist"):
        d = ROOT / junk
        if d.is_dir():
            shutil.rmtree(d, ignore_errors=True)
    encrypt_payload(customer)
    subprocess.check_call([sys.executable, "-m", "poetry", "build", "-f", "wheel"], cwd=ROOT)
    wheels = sorted((ROOT / "dist").glob("*.whl"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not wheels:
        raise SystemExit("poetry produced no wheel")
    strip_wheel(wheels[0])
    out = retag_abi3(wheels[0])
    print("wheel", out)


if __name__ == "__main__":
    main()
