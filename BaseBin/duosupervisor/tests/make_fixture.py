#!/usr/bin/env python3
"""Fixtures for test_supervisor: a small PAX tar laid out like the Procursus
payload (./var/jb prefix, 0:0 owners, 0755/0644, symlinks), its SHA-256 list
in payload-files.sha256 format, a bad tar with a traversal member, and the
archive hashes. Usage: make_fixture.py <outdir>"""
import hashlib
import io
import os
import sys
import tarfile

FILES = {
    "usr/bin/tool": b"#!/bin/sh\necho tool\n",
    "usr/lib/libdemo.dylib": b"\xcf\xfa\xed\xfe fake mach-o\n",
    "etc/demo.conf": b"demo=1\n",
}
DIRS = ["usr", "usr/bin", "usr/lib", "etc"]
LINKS = {"bin/tool": "usr/bin/tool"}  # name -> target


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def build(path: str, bad: bool) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        members = []
        for d in ["var", "var/jb"] + ["var/jb/" + x for x in DIRS]:
            ti = tarfile.TarInfo("./" + d)
            ti.type, ti.mode, ti.uid, ti.gid = tarfile.DIRTYPE, 0o755, 0, 0
            members.append(ti)
        for name, data in FILES.items():
            ti = tarfile.TarInfo("./var/jb/" + name)
            ti.size, ti.mode, ti.uid, ti.gid = len(data), 0o755 if "bin/" in name else 0o644, 0, 0
            members.append((ti, io.BytesIO(data)))
        for name, target in LINKS.items():
            ti = tarfile.TarInfo("./var/jb/" + name)
            ti.type, ti.linkname, ti.mode, ti.uid, ti.gid = tarfile.SYMTYPE, target, 0o777, 0, 0
            members.append(ti)
        for m in members:
            if isinstance(m, tuple):
                tf.addfile(m[0], m[1])
            else:
                tf.addfile(m)
    data = buf.getvalue()
    if bad:
        # a traversal member, written by hand (tarfile refuses to emit it),
        # inserted before the end-of-archive marker so a reader meets it
        end = len(data)
        while end > 0 and not any(data[end - 512:end]):
            end -= 512
        data = data[:end] + ustar_member("./var/jb/../../evil", b"evil") + b"\0" * 1024
    with open(path, "wb") as f:
        f.write(data)
    return data


def ustar_member(name: str, data: bytes) -> bytes:
    h = bytearray(512)
    h[0:len(name)] = name.encode()
    h[100:108] = b"0000644\0"
    h[108:116] = b"0000000\0"
    h[116:124] = b"0000000\0"
    h[124:136] = ("%011o" % len(data)).encode() + b"\0"
    h[136:148] = b"00000000000\0"
    h[148:156] = b"        "
    h[156] = ord("0")
    h[257:263] = b"ustar\0"
    h[263:265] = b"00"
    chk = sum(h)
    h[148:156] = ("%06o\0 " % chk).encode()
    out = bytes(h) + data + b"\0" * (512 - len(data) % 512)
    return out


def main() -> int:
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    good = build(os.path.join(out, "good.tar"), False)
    build(os.path.join(out, "bad.tar"), True)
    with open(os.path.join(out, "payload-files.sha256"), "w") as f:
        for name, data in sorted(FILES.items()):
            f.write("%s  /var/jb/%s\n" % (sha(data).hex(), name))
    with open(os.path.join(out, "good.sha256"), "w") as f:
        f.write(sha(good).hex() + "\n")
    print(sha(good).hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
