#!/usr/bin/env python3
"""duo-resign-payload.py — make the Procursus Duo payload runnable on iOS 27.2.1
without a trust cache.

The stock payload (procursus-duo-rootless-1900.tar) is ad-hoc signed WITH the
Procursus entitlement set: `platform-application` plus ~200 restricted
`com.apple.private.*` / `com.apple.rootless.*` keys (119 Mach-Os, 70 of the 75
executables carry them). AMFI rejects such a binary even in Developer Mode
("bailing out because of restricted entitlements" / "Platform binary with
platform identifier not in trust cache", notes/swarm/B9-unsigned-exec.md
§6.1). What AMFI does admit is a plain ad-hoc signature with no entitlements.

This tool extracts the tarball, rebuilds every Mach-O's signature as
  SuperBlob (0xfade0cc0, ad-hoc) -> one CodeDirectory (0xfade0c02, v0x20400,
  flags = CS_ADHOC, SHA-256, 4 KiB pages, no team, no platform bit)
with no entitlements, requirements or DER blob, and repacks the tree with a
fresh per-file SHA-256 list. Nothing else in the binaries changes: the load
commands, the identifier and the code limit stay as they are, so every page
hash is recomputed over exactly the bytes the linker produced.

Standard library only (hashlib, struct, tarfile); runs on Linux (m1box) and
macOS. `ldid -S` (Procursus) does the same with `-e` omitted; this script
exists because neither ldid nor zsign is installed on the build box.

usage: duo-resign-payload.py <input.tar> <outdir> [--name out.tar]
output: <outdir>/<name>, payload-files.sha256, SHA256SUMS, resign-report.json

The supervisor is NOT processed here; it is built and signed ad-hoc by its
own Makefile. Development signing (one Apple Development identity) is an
option for the supervisor only, see ../README.md.
"""
import argparse
import hashlib
import io
import json
import math
import os
import struct
import sys
import tarfile

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSSLOT_CODEDIRECTORY = 0
CS_ADHOC = 0x2
HASHES = {1: (hashlib.sha1, 20), 2: (hashlib.sha256, 32)}
LINKEDIT_PAGE = 0x4000


class ResignError(Exception):
    pass


def round_up(v, a):
    return (v + a - 1) // a * a


def parse_macho(data):
    """Returns a dict with the fields the signer needs, or None if `data` is
    not a thin little-endian arm64 Mach-O."""
    if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != MH_MAGIC_64:
        return None
    magic, cputype, cpusub, ftype, ncmds, sizeofcmds, flags, _res = struct.unpack_from("<8I", data, 0)
    if cputype != CPU_TYPE_ARM64:
        raise ResignError("not an arm64 Mach-O (cputype %#x); fat or foreign slices are not supported" % cputype)
    off = 32
    cs_cmd_off = None
    cs = None
    linkedit = None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, off)
        if cmd == LC_CODE_SIGNATURE:
            cs_cmd_off = off
            cs = struct.unpack_from("<II", data, off + 8)  # dataoff, datasize
        elif cmd == LC_SEGMENT_64:
            name = data[off + 8:off + 24].split(b"\0")[0]
            if name == b"__LINKEDIT":
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<4Q", data, off + 24)
                linkedit = {"cmd_off": off, "vmsize": vmsize, "fileoff": fileoff, "filesize": filesize}
        off += size
    if cs is None or linkedit is None:
        raise ResignError("no LC_CODE_SIGNATURE or no __LINKEDIT")
    return {"cs_cmd_off": cs_cmd_off, "dataoff": cs[0], "datasize": cs[1], "linkedit": linkedit, "ftype": ftype}


def parse_codedirectory(blob, off):
    (magic, length, version, flags, hash_off, ident_off, n_special, n_code, code_limit) = struct.unpack_from(">9I", blob, off)
    hash_size, hash_type, platform, page_size = struct.unpack_from(">4B", blob, off + 36)
    if magic != CSMAGIC_CODEDIRECTORY:
        raise ResignError("bad CodeDirectory magic %#x" % magic)
    ident = blob[off + ident_off:].split(b"\0")[0]
    return {
        "version": version, "flags": flags, "hash_off": hash_off, "ident": ident, "n_special": n_special,
        "n_code": n_code, "code_limit": code_limit, "hash_size": hash_size, "hash_type": hash_type,
        "platform": platform, "page_size": page_size,
    }


def page_hasher(hash_type):
    if hash_type not in HASHES:
        raise ResignError("unsupported hash type %d" % hash_type)
    return HASHES[hash_type]


def resign(data, rel):
    """Re-sign one thin arm64 Mach-O ad-hoc with no entitlements."""
    info = parse_macho(data)
    if info is None:
        return None
    dataoff, datasize = info["dataoff"], info["datasize"]
    le = info["linkedit"]
    if dataoff + datasize != len(data):
        raise ResignError("%s: signature is not the last thing in the file" % rel)
    if not (le["fileoff"] <= dataoff <= le["fileoff"] + le["filesize"]):
        raise ResignError("%s: signature outside __LINKEDIT" % rel)
    sb_magic, sb_len, sb_count = struct.unpack_from(">3I", data, dataoff)
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise ResignError("%s: bad SuperBlob magic" % rel)
    old_slots = [struct.unpack_from(">II", data, dataoff + 12 + 8 * i) for i in range(sb_count)]
    cd_slots = [o for t, o in old_slots if t == CSSLOT_CODEDIRECTORY]
    if len(cd_slots) != 1:
        raise ResignError("%s: expected one CodeDirectory slot" % rel)
    old = parse_codedirectory(data, dataoff + cd_slots[0])
    digest, hsize = page_hasher(old["hash_type"])
    page = 1 << old["page_size"] if old["page_size"] else len(data)
    code_limit = dataoff
    if old["code_limit"] not in (0, code_limit):
        raise ResignError("%s: code limit %d != dataoff %d" % (rel, old["code_limit"], code_limit))
    n_code = (code_limit + page - 1) // page
    ident = old["ident"] or os.path.basename(rel).encode()
    cd_header_len = 88  # v0x20400 layout as ldid writes it (incl. execSeg fields)
    cd_len = cd_header_len + len(ident) + 1 + n_code * hsize
    new_len = 20 + cd_len

    out = bytearray(data)
    if new_len > datasize:
        # grow the signature in place: update LC_CODE_SIGNATURE and __LINKEDIT first,
        # because both sit in page 0 and are covered by the hashes
        new_datasize = round_up(new_len, 16)
        struct.pack_into("<I", out, info["cs_cmd_off"] + 12, new_datasize)
        new_filesize = (dataoff - le["fileoff"]) + new_datasize
        struct.pack_into("<Q", out, le["cmd_off"] + 24 + 16, new_filesize)  # filesize
        if round_up(new_filesize, LINKEDIT_PAGE) > le["vmsize"]:
            struct.pack_into("<Q", out, le["cmd_off"] + 24 + 8, round_up(new_filesize, LINKEDIT_PAGE))  # vmsize
        datasize = new_datasize
        out.extend(b"\0" * (dataoff + datasize - len(out)))
    # zero the old signature area, then hash the code pages
    out[dataoff:dataoff + datasize] = b"\0" * datasize
    # the last page is hashed over its remaining bytes only (no zero padding)
    hashes = b"".join(digest(bytes(out[i:min(i + page, code_limit)])).digest() for i in range(0, code_limit, page))
    cd = struct.pack(">9I", CSMAGIC_CODEDIRECTORY, cd_len, old["version"], CS_ADHOC,
                     cd_header_len + len(ident) + 1, cd_header_len, 0, n_code, code_limit)
    cd += struct.pack(">4B", hsize, old["hash_type"], 0, old["page_size"])  # hashSize, hashType, platform=0, pageSize
    cd += struct.pack(">IIIIQ", 0, 0, 0, 0, 0)  # spare2, scatter, team, spare3, codeLimit64
    cd += struct.pack(">QQQ", 0, 0, 0)  # execSegBase, execSegLimit, execSegFlags
    cd += ident + b"\0" + hashes
    if len(cd) != cd_len:
        raise ResignError("%s: CodeDirectory length mismatch" % rel)
    sb = struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, new_len, 1) + struct.pack(">II", CSSLOT_CODEDIRECTORY, 20) + cd
    out[dataoff:dataoff + len(sb)] = sb
    return bytes(out), {"rel": rel, "identifier": ident.decode("utf-8", "replace"), "code_slots": n_code,
                        "old_slots": sorted(t for t, _ in old_slots), "old_flags": old["flags"],
                        "old_bytes": len(data), "new_bytes": len(out)}


def verify(data, rel):
    """Independent re-check of one re-signed binary. Returns (ok, why)."""
    info = parse_macho(data)
    if info is None:
        return True, "not a Mach-O"
    dataoff, datasize = info["dataoff"], info["datasize"]
    blob = data[dataoff:dataoff + datasize]
    magic, length, count = struct.unpack_from(">3I", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE or count != 1:
        return False, "unexpected SuperBlob"
    slot_type, slot_off = struct.unpack_from(">II", blob, 12)
    if slot_type != CSSLOT_CODEDIRECTORY:
        return False, "unexpected slot %d" % slot_type
    cd = parse_codedirectory(blob, slot_off)
    if cd["flags"] != CS_ADHOC or cd["platform"] != 0 or cd["n_special"] != 0:
        return False, "flags/platform/special slots not clean: %r" % (cd,)
    digest, hsize = page_hasher(cd["hash_type"])
    page = 1 << cd["page_size"]
    for i in range(cd["n_code"]):
        start = i * page
        chunk = data[start:min(start + page, dataoff)]
        if digest(chunk).digest() != blob[slot_off + cd["hash_off"] + i * hsize: slot_off + cd["hash_off"] + (i + 1) * hsize]:
            return False, "page %d hash mismatch" % i
    # no entitlements / requirements / DER blob is left: the SuperBlob has one slot
    return True, "ok"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("input")
    ap.add_argument("outdir")
    ap.add_argument("--name", default="procursus-duo-rootless-1900-adhoc.tar")
    ap.add_argument("--prefix", default="/var/jb/", help="path prefix of the per-file hash list")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    out_tar = os.path.join(args.outdir, args.name)
    report = {"input": args.input, "machos": [], "files": 0, "dirs": 0, "symlinks": 0, "other": 0}
    file_hashes = {}

    with tarfile.open(args.input, "r:*") as src, tarfile.open(out_tar, "w", format=tarfile.PAX_FORMAT) as dst:
        for m in src:
            data = None
            if m.isfile():
                data = src.extractfile(m).read()
                report["files"] += 1
                if data[:4] == b"\xcf\xfa\xed\xfe":
                    signed = resign(data, m.name)
                    if signed:
                        data, entry = signed
                        entry["verify"] = verify(data, m.name)
                        if not entry["verify"][0]:
                            raise ResignError("%s: %s" % (m.name, entry["verify"][1]))
                        report["machos"].append(entry)
                rel = m.name
                for p in ("./", "var/jb/"):
                    if rel.startswith(p):
                        rel = rel[len(p):]
                if not rel.startswith(args.prefix):
                    rel = args.prefix + rel
                file_hashes[rel] = hashlib.sha256(data).digest()
            elif m.isdir():
                report["dirs"] += 1
            elif m.issym():
                report["symlinks"] += 1
            else:
                report["other"] += 1
            if data is not None:
                m.size = len(data)
                dst.addfile(m, io.BytesIO(data))
            else:
                dst.addfile(m)

    list_name = "payload-files.sha256"
    with open(os.path.join(args.outdir, list_name), "w") as f:
        for rel in sorted(file_hashes):
            f.write("%s  %s\n" % (file_hashes[rel].hex(), rel))
    tar_sha = hashlib.sha256(open(out_tar, "rb").read()).hexdigest()
    list_sha = hashlib.sha256(open(os.path.join(args.outdir, list_name), "rb").read()).hexdigest()
    with open(os.path.join(args.outdir, "SHA256SUMS"), "w") as f:
        f.write("%s  %s\n" % (tar_sha, args.name))
        f.write("%s  %s\n" % (list_sha, list_name))
    report.update({"output": out_tar, "sha256": tar_sha, "files_sha256": list_sha, "list": list_name})
    with open(os.path.join(args.outdir, "resign-report.json"), "w") as f:
        json.dump(report, f, indent=1)

    print("re-signed %d Mach-O(s) without entitlements; %d files, %d dirs, %d symlinks" %
          (len(report["machos"]), report["files"], report["dirs"], report["symlinks"]))
    print("tar   %s  %s" % (tar_sha, out_tar))
    print("list  %s  %s" % (list_sha, list_name))
    print("push to the device (Documents of the Dopamine app):")
    print("  xcrun devicectl device copy to --device <UDID> --domain-type appDataContainer "
          "--domain-identifier com.opa334.Dopamine --source '%s' --destination Documents/%s" % (out_tar, args.name))
    print("  xcrun devicectl device copy to --device <UDID> --domain-type appDataContainer "
          "--domain-identifier com.opa334.Dopamine --source '%s' --destination Documents/%s" %
          (os.path.join(args.outdir, list_name), list_name))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ResignError as e:
        print("resign failed: %s" % e, file=sys.stderr)
        sys.exit(1)
