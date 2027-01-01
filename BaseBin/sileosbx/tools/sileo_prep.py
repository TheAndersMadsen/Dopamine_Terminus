#!/usr/bin/env python3
"""sileo_prep.py — prepare Sileo.app for the Duo sidestep on the host.

Runs anywhere with python3 (the Mac, the CI runner, m1box). No Xcode and no
signing identity are needed: the result is an unsigned (or ad-hoc, when
`ldid` is on PATH) Sileo.app that the Mac re-signs with the ONE Apple
Development identity. Python 3.8+, standard library only.

What it does, and why:

  1. unpacks the rootless Sileo deb (Procursus, org.coolstar.sileo 2.5.1,
     sha256 pinned) -> Sileo.app
  2. copies liblzma.5, libzstd.1 and libiosexec.1 (Procursus debs, sha256
     pinned; liblzma and libzstd both load libiosexec themselves) into
     Sileo.app/Frameworks/, because Sileo links them by @rpath and its only
     rpaths are /usr/lib/swift, /opt/procursus/lib, /var/jb/usr/local/lib,
     /var/jb/usr/lib and /usr/lib/libswift/stable: nothing it can reach from
     its sandbox at dyld time, and nothing that would pass library validation
  3. copies libsileosbx.dylib (BaseBin/sileosbx, the token injector) into
     Sileo.app/Frameworks/
  4. patches the Sileo executable in place: adds the LC_RPATH
     @executable_path/Frameworks and the LC_LOAD_DYLIB
     @executable_path/Frameworks/libsileosbx.dylib (both inside the header
     padding; nothing else moves). The old code signature is invalid after
     that, so the bundle must be (re-)signed: ad-hoc here when ldid exists,
     with the development identity on the Mac in every case
  5. removes giveMeRoot (iOS < 13 only; carries platform-application and
     skip-library-validation) and the stale _CodeSignature
  6. writes Sileo.entitlements.plist: the four keys a wildcard Apple
     Development profile grants, with TEAMID as the placeholder. Everything
     in the original signature (platform-application, com.apple.private.*,
     the sandbox exception lists, task_for_pid-allow, ...) cannot be granted
     and is dropped; none of it is needed for the UI

Usage (CI, and on the Mac without arguments):

    python3 BaseBin/sileosbx/tools/sileo_prep.py --out build/sidestep --ipa

    --deb PATH            Sileo deb (default: Application/Dopamine/Resources/sileo.deb)
    --injector PATH       libsileosbx.dylib (default: BaseBin/sileosbx/libsileosbx.dylib)
    --deb-cache DIR       where pinned debs are downloaded to / read from (default: out/debs)
    --no-fetch            never download; fail when a pinned deb is missing locally
    --allow-unknown-deb   accept a Sileo deb with another sha256 (print it)
    --out DIR             output directory (default: ./build/sidestep)
    --ipa                 also write <out>/Sileo-sidestep.ipa (Payload/Sileo.app)
    --no-adhoc            do not ad-hoc sign even when ldid is on PATH
"""
import argparse
import hashlib
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))

PROCURSUS_POOL = "https://apt.procurs.us/pool/main/iphoneos-arm64-rootless/1900/"
SILEO = {
    "package": "org.coolstar.sileo",
    "version": "2.5.1",
    "bundle_id": "org.coolstar.SileoStore",
    "executable": "Sileo",
    "deb": "org.coolstar.sileo_2.5.1_iphoneos-arm64.deb",
    "url": PROCURSUS_POOL + "sileo/org.coolstar.sileo_2.5.1_iphoneos-arm64.deb",
    "sha256": "8e3c90e5a7d32f4ca207a0ac30d3cfa8a13dca86a2b4e11cb3f9e5c68d7bc97a",
    "size": 2909972,
}
PACKAGES_INDEX = {
    "url": "https://apt.procurs.us/dists/1900/main/binary-iphoneos-arm64/Packages",
    "sha256": "f12bbb4e67e87499e040bc4038f36661a04bfd89cfef5f5fceb2ca94e2c8c014",
}
# (deb, url, sha256, member inside data.tar, name inside Sileo.app/Frameworks)
PINNED_LIBS = [
    ("liblzma5_5.4.4_iphoneos-arm64.deb", PROCURSUS_POOL + "xz/liblzma5_5.4.4_iphoneos-arm64.deb",
     "9c6c606fe1bf1f7546f24f13e29dcc595e0e9be652cc3b28bc3ddf232b46879d",
     "var/jb/usr/lib/liblzma.5.dylib", "liblzma.5.dylib"),
    # the deb ships libzstd.1.dylib as a symlink to libzstd.1.5.4.dylib; the
    # real file is copied under the symlink's name (its install name is
    # @rpath/libzstd.1.dylib, which is what Sileo and liblzma look up)
    ("libzstd1_1.5.4_iphoneos-arm64.deb", PROCURSUS_POOL + "zstd/libzstd1_1.5.4_iphoneos-arm64.deb",
     "c5f5917c5a1e45160cf5191ad7aa42e93a10a1f7639b1e56694a743c6b1978a6",
     "var/jb/usr/lib/libzstd.1.5.4.dylib", "libzstd.1.dylib"),
    ("libiosexec1_1.3.1_iphoneos-arm64.deb", PROCURSUS_POOL + "libiosexec/libiosexec1_1.3.1_iphoneos-arm64.deb",
     "fa219a841c7852a293e62f1fce83fc975f272b4875e258575943d4b6d6df10d3",
     "var/jb/usr/lib/libiosexec.1.dylib", "libiosexec.1.dylib"),
]

INJECTOR_NAME = "libsileosbx.dylib"
FRAMEWORKS_RPATH = "@executable_path/Frameworks"

MH_MAGIC_64 = 0xFEEDFACF
LC_REQ_DYLD = 0x80000000
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_ID_DYLIB = 0x0D
LC_RPATH = 0x1C | LC_REQ_DYLD
LC_CODE_SIGNATURE = 0x1D

ENTITLEMENTS = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>application-identifier</key>
\t<string>TEAMID.org.coolstar.SileoStore</string>
\t<key>com.apple.developer.team-identifier</key>
\t<string>TEAMID</string>
\t<key>get-task-allow</key>
\t<true/>
\t<key>keychain-access-groups</key>
\t<array>
\t\t<string>TEAMID.org.coolstar.SileoStore</string>
\t</array>
</dict>
</plist>
"""

README_SIGN = """# Sileo (sidestep build) — signing and installing on the Mac

This Sileo.app was prepared by BaseBin/sileosbx/tools/sileo_prep.py: the
Procursus rootless Sileo %s deb plus liblzma, libzstd and libiosexec in
Frameworks/, plus libsileosbx.dylib (the token injector) and the two load
commands that make Sileo load it. It is %s.
Sign it with the SAME Apple Development identity and wildcard profile you use
for Dopamine (team %s). Every dylib must end up with the same Team ID as the
Sileo executable, or library validation kills Sileo at launch.

## zsign (what sign_and_install.sh already does for Dopamine)

    TEAMID=KPQZZ39286
    sed "s/TEAMID/$TEAMID/g" Sileo.entitlements.plist > Sileo.entitlements.team.plist
    zsign -f -k ./.sign/pkey.p12 -p "$PW" -m ./.sign/development.cer \\
          -b org.coolstar.SileoStore -m ./.sign/profile.mobileprovision \\
          -e Sileo.entitlements.team.plist -o Sileo.signed.ipa Sileo-sidestep.ipa

`-e` replaces the entitlements of the Sileo executable with the four keys the
wildcard profile grants. zsign embeds the profile and re-signs Frameworks/*.

## codesign (Xcode)

    IDENTITY="Apple Development: <your name> (KPQZZ39286)"   # security find-identity -v -p codesigning
    rm -rf Sileo.app/_CodeSignature
    cp <wildcard>.mobileprovision Sileo.app/embedded.mobileprovision
    for f in Sileo.app/Frameworks/*.dylib; do
        codesign -f -s "$IDENTITY" --timestamp=none "$f" || exit 1
    done
    sed "s/TEAMID/KPQZZ39286/g" Sileo.entitlements.plist > Sileo.entitlements.team.plist
    codesign -f -s "$IDENTITY" --timestamp=none --entitlements Sileo.entitlements.team.plist Sileo.app
    codesign --verify --deep --strict Sileo.app && codesign -dvv Sileo.app

## install and launch (device never leaves 27.2.1)

    xcrun devicectl device install app --device "$UDID" <Sileo signed .ipa or Sileo.app>
    # 1. run the Dopamine flow first (it writes the tokens file into Sileo's container):
    #      devicectl launch com.opa334.Dopamine with -duo-sidestep-autorun
    # 2. then, from the Home Screen or:
    xcrun devicectl device process launch --device "$UDID" --terminate-existing org.coolstar.SileoStore

Fallback when the load command is not wanted: launch with the environment
variable instead (needs get-task-allow, which the development profile has):

    xcrun devicectl device process launch --device "$UDID" --terminate-existing \\
        --environment-variables '{"DYLD_INSERT_LIBRARIES":"@executable_path/Frameworks/libsileosbx.dylib"}' \\
        org.coolstar.SileoStore

## what Sileo can and cannot do afterwards

  UI, Featured page, Sources tab, the SQLite database in its own container: yes.
  Refreshing sources, installing packages (apt/dpkg): EPERM while no rooted
  supervisor is running. On 27.2.1 the kernel's exec hook only lets launchd
  spawn untrusted binaries (Sandbox::hook..execve: "only launchd is allowed to
  spawn untrusted binaries"), so no sandbox token can make Sileo run
  /var/jb/usr/bin/dpkg itself. With the rooted supervisor running (K3:
  pre-launched as its own dev-signed app, never exec'd first inside a
  session), the problem is solved by routing Sileo's package operations
  through the supervisor's PKG_* socket messages instead of posix_spawn; see
  notes/swarm/K4-sidestep-sileo.md.

## files

    SHA256SUMS              every file of Sileo.app before signing
    Sileo.entitlements.plist  the four grantable keys, TEAMID placeholder
    prep-report.txt          what the tool saw and changed
"""


def log(msg):
    print("sileo_prep: " + msg, flush=True)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(url, dest, sha256):
    """Downloads `url` to `dest` unless a file with the pinned hash is there."""
    if os.path.exists(dest) and sha256_file(dest) == sha256:
        log("cached %s (sha256 ok)" % os.path.basename(dest))
        return dest
    if not url:
        raise SystemExit("sileo_prep: %s is missing locally and downloading is disabled" % dest)
    log("downloading %s" % url)
    tmp = dest + ".part"
    # apt.procurs.us answers 403 to Python's default User-Agent (CI run
    # 53204913692); send a plain client UA, and fall back to the curl binary
    request = urllib.request.Request(url, headers={"User-Agent": "curl/8.4.0", "Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=120) as r, open(tmp, "wb") as f:
            shutil.copyfileobj(r, f)
    except OSError as error:
        log("urllib failed (%s), trying curl" % error)
        subprocess.run(["curl", "-fsSL", "--max-time", "180", "-A", "curl/8.4.0", "-o", tmp, url], check=True)
    got = sha256_file(tmp)
    if got != sha256:
        os.remove(tmp)
        raise SystemExit("sileo_prep: %s has sha256 %s, pinned %s" % (url, got, sha256))
    os.replace(tmp, dest)
    return dest


# ---------------------------------------------------------------- archives

def ar_members(data):
    if data[:8] != b"!<arch>\n":
        raise SystemExit("sileo_prep: not an ar archive")
    out = {}
    off = 8
    while off + 60 <= len(data):
        hdr = data[off:off + 60]
        name = hdr[0:16].decode("ascii", "replace").strip().rstrip("/")
        try:
            size = int(hdr[48:58].decode("ascii").strip())
        except ValueError:
            break
        out[name] = data[off + 60:off + 60 + size]
        off += 60 + size + (size & 1)
    return out


def extract_tar(tar_bytes, member_name, dest):
    """Extracts one data.tar.* member with tarfile, or with the system tar for
    compression Python cannot read itself (zstd before 3.14)."""
    suffix = os.path.basename(member_name)[len("data.tar"):]  # ".xz", ".zst", ...
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(tar_bytes)
        name = tmp.name
    try:
        if suffix in (".zst", ".zstd"):
            subprocess.run(["tar", "-xf", name, "-C", dest], check=True)
            return
        with tarfile.open(name, "r:*") as tf:
            try:
                tf.extractall(dest, filter="data")
            except TypeError:  # Python < 3.12
                tf.extractall(dest)
    finally:
        os.remove(name)


def deb_files(deb_path, wanted, workdir):
    """Returns {wanted member path: extracted file path} from a .deb."""
    with open(deb_path, "rb") as f:
        members = ar_members(f.read())
    data_name = next((n for n in members if n.startswith("data.tar")), None)
    if not data_name:
        raise SystemExit("sileo_prep: %s has no data.tar member" % deb_path)
    dest = tempfile.mkdtemp(prefix="deb_", dir=workdir)
    extract_tar(members[data_name], data_name, dest)
    out = {}
    for member in wanted:
        path = os.path.join(dest, member)
        if not os.path.isfile(path):
            raise SystemExit("sileo_prep: %s does not contain %s" % (deb_path, member))
        out[member] = path
    return out


# ---------------------------------------------------------------- Mach-O

def macho_thin(data, cputype=0x0100000C):
    """The arm64 slice of a thin or fat (universal) little-endian Mach-O."""
    if len(data) < 4:
        raise SystemExit("sileo_prep: truncated Mach-O")
    if struct.unpack_from(">I", data, 0)[0] == 0xCAFEBABE:  # universal, big-endian header
        count = struct.unpack_from(">I", data, 4)[0]
        for i in range(count):
            ctype, csub, offset, size, _align = struct.unpack_from(">IIIII", data, 8 + 20 * i)
            if ctype == cputype:
                return data[offset:offset + size]
        raise SystemExit("sileo_prep: the fat Mach-O has no arm64 slice")
    return data


def macho_info(data):
    data = macho_thin(data)
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<8I", data, 0)
    if magic != MH_MAGIC_64:
        raise SystemExit("sileo_prep: not a thin 64-bit Mach-O (magic 0x%x)" % magic)
    cmds = []
    first_section = None
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        name = None
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_ID_DYLIB, LC_RPATH, 0x8000001F, 0x1F):
            name_off = struct.unpack_from("<I", data, off + 8)[0]
            end = data.index(b"\0", off + name_off)
            name = data[off + name_off:end].decode("utf-8", "replace")
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            for s in range(nsects):
                # section_64: sectname16 segname16 addr8 size8 offset4 -> +48
                soff = struct.unpack_from("<I", data, off + 72 + 80 * s + 48)[0]
                if soff and (first_section is None or soff < first_section):
                    first_section = soff
        cmds.append((cmd, cmdsize, name))
        off += cmdsize
    return {"cputype": cputype, "cpusub": cpusub, "filetype": filetype, "ncmds": ncmds,
            "sizeofcmds": sizeofcmds, "flags": flags, "commands": cmds,
            "header_end": 32 + sizeofcmds, "first_section": first_section}


def macho_has(data, cmd, name):
    info = macho_info(data)
    return any(c == cmd and n == name for c, _, n in info["commands"])


def macho_add_dylib_command(data, cmd, name):
    """Appends LC_RPATH / LC_LOAD_DYLIB inside the header padding, in place."""
    info = macho_info(data)
    string = name.encode("utf-8") + b"\0"
    cmdsize = (24 + len(string) + 7) & ~7
    if info["first_section"] is None or info["header_end"] + cmdsize > info["first_section"]:
        raise SystemExit("sileo_prep: no room for %s (header ends 0x%x, first section 0x%x)"
                         % (name, info["header_end"], info["first_section"] or 0))
    command = struct.pack("<IIIIII", cmd, cmdsize, 24, 0, 0, 0) + string
    command += b"\0" * (cmdsize - len(command))
    data[info["header_end"]:info["header_end"] + cmdsize] = command
    struct.pack_into("<II", data, 16, info["ncmds"] + 1, info["sizeofcmds"] + cmdsize)
    return info["header_end"]


def macho_delete_rpaths(data, names):
    """Removes LC_RPATH entries the way install_name_tool -delete_rpath does:
    the load commands are compacted in place. Every command is self-contained
    (its string offsets are relative to its own start) and every file offset
    in the header is absolute, so nothing else needs fixing."""
    info = macho_info(bytes(data))
    kept = bytearray()
    deleted = []
    off = 32
    for cmd, cmdsize, name in info["commands"]:
        if cmd == LC_RPATH and name in names:
            deleted.append(name)
        else:
            kept += data[off:off + cmdsize]
        off += cmdsize
    if not deleted:
        return deleted
    old_end = 32 + info["sizeofcmds"]
    data[32:old_end] = bytes(old_end - 32)
    data[32:32 + len(kept)] = kept
    struct.pack_into("<II", data, 16, info["ncmds"] - len(deleted), len(kept))
    return deleted


def is_macho(path):
    try:
        with open(path, "rb") as f:
            head = f.read(8)
        if len(head) < 4:
            return False
        if struct.unpack_from(">I", head, 0)[0] == 0xCAFEBABE:
            return True  # universal
        return struct.unpack("<I", head[:4])[0] == MH_MAGIC_64
    except (OSError, struct.error):
        return False


def adhoc_sign(path, entitlements=None):
    args = ["ldid"]
    if entitlements:
        args.append("-S" + entitlements)
    else:
        args.append("-s")
    args.append(path)
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--deb", default=os.path.join(REPO_ROOT, "Application", "Dopamine", "Resources", "sileo.deb"))
    ap.add_argument("--injector", default=os.path.join(REPO_ROOT, "BaseBin", "sileosbx", INJECTOR_NAME))
    ap.add_argument("--deb-cache")
    ap.add_argument("--no-fetch", action="store_true")
    ap.add_argument("--allow-unknown-deb", action="store_true")
    ap.add_argument("--out", default=os.path.join(os.getcwd(), "build", "sidestep"))
    ap.add_argument("--ipa", action="store_true")
    ap.add_argument("--no-adhoc", action="store_true")
    args = ap.parse_args()

    out = os.path.abspath(args.out)
    cache = os.path.abspath(args.deb_cache) if args.deb_cache else os.path.join(out, "debs")
    os.makedirs(cache, exist_ok=True)
    os.makedirs(out, exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="sileo_prep_")
    report = []
    try:
        # 1. Sileo deb
        deb = os.path.abspath(args.deb)
        if not os.path.exists(deb) and not args.no_fetch:
            deb = fetch(SILEO["url"], os.path.join(cache, SILEO["deb"]), SILEO["sha256"])
        if not os.path.exists(deb):
            raise SystemExit("sileo_prep: Sileo deb not found: %s" % deb)
        got = sha256_file(deb)
        if got != SILEO["sha256"]:
            msg = "Sileo deb sha256 %s is not the pinned %s" % (got, SILEO["sha256"])
            if not args.allow_unknown_deb:
                raise SystemExit("sileo_prep: " + msg + " (--allow-unknown-deb to accept)")
            report.append("WARNING " + msg)
        report.append("Sileo deb %s sha256 %s (%d bytes)" % (os.path.basename(deb), got, os.path.getsize(deb)))

        # 2. dependency debs
        libs = []
        for deb_name, url, sha, member, framework_name in PINNED_LIBS:
            local = os.path.join(cache, deb_name)
            if not (os.path.exists(local) and sha256_file(local) == sha):
                if args.no_fetch:
                    raise SystemExit("sileo_prep: %s missing in %s and --no-fetch" % (deb_name, cache))
                fetch(url, local, sha)
            libs.append((local, member, framework_name))
            report.append("lib %s from %s (sha256 %s)" % (framework_name, deb_name, sha))

        # 3. injector
        injector = os.path.abspath(args.injector)
        if not os.path.isfile(injector):
            raise SystemExit("sileo_prep: %s not built (make -C BaseBin/sileosbx)" % injector)
        with open(injector, "rb") as f:
            injector_bytes = f.read()
        iinfo = macho_info(injector_bytes)
        report.append("injector %s cputype 0x%x cpusub 0x%x (%d bytes, sha256 %s)" % (
            INJECTOR_NAME, iinfo["cputype"], iinfo["cpusub"], len(injector_bytes), hashlib.sha256(injector_bytes).hexdigest()))

        # 4. unpack Sileo.app
        app_prefix = "var/jb/Applications/%s.app/" % "Sileo"
        extracted = tempfile.mkdtemp(prefix="sileo_", dir=workdir)
        with open(deb, "rb") as f:
            members = ar_members(f.read())
        data_name = next(n for n in members if n.startswith("data.tar"))
        extract_tar(members[data_name], data_name, extracted)
        source_app = os.path.join(extracted, "var", "jb", "Applications", "Sileo.app")
        if not os.path.isdir(source_app):
            raise SystemExit("sileo_prep: the deb does not carry var/jb/Applications/Sileo.app")
        app = os.path.join(out, "Sileo.app")
        if os.path.exists(app):
            shutil.rmtree(app)
        shutil.move(source_app, app)
        report.append("unpacked %s (%s)" % (app, data_name))

        # 5. identity checks on Info.plist
        with open(os.path.join(app, "Info.plist"), "rb") as f:
            info = plistlib.load(f)
        if info.get("CFBundleIdentifier") != SILEO["bundle_id"] or info.get("CFBundleExecutable") != SILEO["executable"]:
            raise SystemExit("sileo_prep: unexpected bundle %r / executable %r" % (
                info.get("CFBundleIdentifier"), info.get("CFBundleExecutable")))
        report.append("bundle %s version %s minimum iOS %s" % (
            info.get("CFBundleIdentifier"), info.get("CFBundleShortVersionString"), info.get("MinimumOSVersion")))

        # 6. Frameworks: three Procursus dylibs + the injector
        frameworks = os.path.join(app, "Frameworks")
        os.makedirs(frameworks, exist_ok=True)
        for local, member, framework_name in libs:
            path = deb_files(local, [member], workdir)[member]
            dest = os.path.join(frameworks, framework_name)
            shutil.copyfile(path, dest)
            os.chmod(dest, 0o755)
            with open(dest, "rb") as f:
                d = f.read()
            linfo = macho_info(d)
            install = next((n for c, _, n in linfo["commands"] if c == LC_ID_DYLIB), "?")
            needs = [n for c, _, n in linfo["commands"] if c in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB) and n and n.startswith("@rpath")]
            report.append("framework %s <- %s (install name %s, needs %s, %d bytes)" % (
                framework_name, os.path.basename(local), install, needs or "nothing by rpath", len(d)))
        dest = os.path.join(frameworks, INJECTOR_NAME)
        with open(dest, "wb") as f:
            f.write(injector_bytes)
        os.chmod(dest, 0o755)

        # 7. the executable: rpath + load command
        exe = os.path.join(app, SILEO["executable"])
        with open(exe, "rb") as f:
            data = bytearray(f.read())
        if data[:4] != b"\xcf\xfa\xed\xfe":
            raise SystemExit("sileo_prep: the Sileo executable is not a thin little-endian Mach-O; the patcher handles thin files only")
        before = macho_info(bytes(data))
        if before["cputype"] != 0x0100000C:
            raise SystemExit("sileo_prep: Sileo is not arm64 (cputype 0x%x); the injector's arm64e slice is not enough" % before["cputype"])
        added = []
        # The stock rpaths point into the bootstrap (/var/jb/usr/lib, once it
        # exists) and at the build machine. Left in place, dyld could pick the
        # bootstrap's ad-hoc, Procursus-signed liblzma over ours, and library
        # validation would then kill Sileo. Frameworks/ becomes the only
        # candidate that can hold these libraries.
        dropped = macho_delete_rpaths(data, {"/opt/procursus/lib", "/var/jb/usr/local/lib", "/var/jb/usr/lib"})
        if dropped:
            report.append("rpaths removed: " + ", ".join(dropped))
        if not macho_has(bytes(data), LC_RPATH, FRAMEWORKS_RPATH):
            macho_add_dylib_command(data, LC_RPATH, FRAMEWORKS_RPATH)
            added.append("LC_RPATH " + FRAMEWORKS_RPATH)
        load = FRAMEWORKS_RPATH + "/" + INJECTOR_NAME
        if not macho_has(bytes(data), LC_LOAD_DYLIB, load):
            macho_add_dylib_command(data, LC_LOAD_DYLIB, load)
            added.append("LC_LOAD_DYLIB " + load)
        after = macho_info(bytes(data))
        if after["first_section"] is not None and after["header_end"] > after["first_section"]:
            raise SystemExit("sileo_prep: header grew past the first section")
        with open(exe, "wb") as f:
            f.write(data)
        rpaths = [n for c, _, n in after["commands"] if c == LC_RPATH]
        report.append("executable: %d load commands -> %d, header 0x%x -> 0x%x, first section 0x%x; added: %s" % (
            before["ncmds"], after["ncmds"], before["header_end"], after["header_end"], after["first_section"], ", ".join(added) or "nothing"))
        report.append("executable rpaths now: " + ", ".join(rpaths))
        for c, _, n in after["commands"]:
            if c in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB) and n and n.startswith("@rpath/") and "swift" not in n:
                resolved = [rn for rn in rpaths if rn.startswith("@executable_path") or rn.startswith("@loader_path")]
                report.append("executable needs %s (resolved through %s in Frameworks/)" % (n, ", ".join(resolved) or "an rpath that does not exist"))
        os.chmod(exe, 0o755)

        # 8. leftovers that must not be signed with the app
        for leftover in (os.path.join(app, "giveMeRoot"), os.path.join(app, "_CodeSignature")):
            if os.path.isdir(leftover):
                shutil.rmtree(leftover)
                report.append("removed %s" % os.path.relpath(leftover, app))
            elif os.path.exists(leftover):
                os.remove(leftover)
                report.append("removed %s (iOS < 13 helper with platform entitlements)" % os.path.relpath(leftover, app))

        # 9. entitlements + sums (before any signing)
        with open(os.path.join(out, "Sileo.entitlements.plist"), "w") as f:
            f.write(ENTITLEMENTS)
        sums = []
        for root, _, files in os.walk(app):
            for name in sorted(files):
                path = os.path.join(root, name)
                sums.append("%s  %s" % (sha256_file(path), os.path.relpath(path, out)))
        with open(os.path.join(out, "SHA256SUMS"), "w") as f:
            f.write("\n".join(sums) + "\n")

        # 10. ad-hoc signature so the bundle is self-consistent until the Mac re-signs it
        ldid = shutil.which("ldid")
        signed = "unsigned"
        if ldid and not args.no_adhoc:
            for root, _, files in os.walk(app):
                for name in sorted(files):
                    path = os.path.join(root, name)
                    if is_macho(path) and os.path.realpath(path) == os.path.realpath(exe):
                        continue
                    if is_macho(path):
                        adhoc_sign(path)
            adhoc_sign(exe)
            signed = "ad-hoc signed with ldid (no entitlements)"
            report.append("ad-hoc signed every Mach-O with ldid; the Mac must re-sign with the development identity")
        else:
            report.append("ldid not found: the Mach-O signature of Sileo is stale, codesign -f / zsign replace it")
        with open(os.path.join(out, "prep-report.txt"), "w") as f:
            f.write("\n".join(report) + "\n")
        with open(os.path.join(out, "README-sign.md"), "w") as f:
            f.write(README_SIGN % (SILEO["version"], signed, "KPQZZ39286"))

        # 11. optional IPA (Payload/Sileo.app, zipped from the prepared bundle)
        if args.ipa:
            ipa = os.path.join(out, "Sileo-sidestep.ipa")
            if os.path.exists(ipa):
                os.remove(ipa)
            with zipfile.ZipFile(ipa, "w", zipfile.ZIP_DEFLATED) as z:
                for root, dirs, files in os.walk(app):
                    dirs.sort()
                    for name in sorted(files):
                        path = os.path.join(root, name)
                        z.write(path, "Payload/" + os.path.relpath(path, out))
            report.append("wrote %s (%d bytes, sha256 %s)" % (ipa, os.path.getsize(ipa), sha256_file(ipa)))
            with open(os.path.join(out, "prep-report.txt"), "w") as f:
                f.write("\n".join(report) + "\n")
        for line in report:
            log(line)
        log("done: " + app)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
