# duosupervisor

The root supervisor of the **SPTM-free Duo jailbreak flow** (iPhone19,4 / A20 Pro,
iOS 27.2.1, 24B91034). Plain C, no Foundation, no entitlements.

## Why it exists

On this build the Sandbox exec hook only lets an untrusted (ad-hoc or
development-signed) image run when the exec'ing process has `p_ppid == 1`
(`Sandbox::hook..execve`, 0xfffffe000a97c4cc; B9 §1). `launchd` is the only
trusted spawner we can drive: the Dopamine app parks one of its threads with
the Terminus RemoteCall engine and runs `posix_spawn` inside it
(`krw_duo_launchd_session`, B8). The child is uid 0, unsandboxed and a child of
pid 1, so it runs. That child is this supervisor. It then does, for the app,
everything the sandboxed app cannot: stage `/var/jb`, run single tools as root,
write and read files, and report an honest status.

What it **cannot** do is give depth 2: a tool that the supervisor starts may
run, but whatever *that tool* spawns is denied (the tool itself is not a
trusted spawner and its children do not have `p_ppid == 1`). That is why
`dpkg -i` with maintainer scripts, `apt-get` and every shell script line fail,
and why the flow does not claim a working package manager. "Blessing" a binary
(flipping the AMFI identity byte) needs the kernel call `_zalloc_ro_mut`, which
RemoteCall (EL0 only) does not provide; it is not attempted.

## Build

```sh
make                    # iOS: ./duosupervisor, ad-hoc, no entitlements (needs Xcode + ldid)
make -f Makefile.host   # Linux/macOS: .host/duosupervisor + .host/test_supervisor
make -f Makefile.host test
```

`make -C BaseBin` (what the app's build and CI run) builds it as well, as a
`.PHONY` subproject: the rule is named like its directory, and without
`.PHONY` make took the directory for an up-to-date target and silently skipped
the recipe, so the app shipped without its supervisor.

The host tests (all passing on m1box) cover the wire protocol, the tar reader
and staging, the two-phase exec, the file-operation policy and the socket
server end to end, including the DIRECT route with a working directory and
captured output. `make -f Makefile.host test` rebuilds the server binary it
runs. The tests cannot show the kernel side (the `p_ppid` rewrite, AMFI, the
Sandbox hook); that needs the device.

### Signing

Ad-hoc with **empty** entitlements (`ldid -Cadhoc -s`). Do not add a
`.entitlements.plist`: `platform-application` or any restricted entitlement
makes AMFI reject an ad-hoc binary on the Duo ("bailing out because of
restricted entitlements", B9 §6.1). The supervisor loads only libSystem, so
library validation does not matter for it.

Optional development signing (only if a later test shows that ad-hoc code is
not enough for the supervisor itself):

```sh
# on a Mac with the Apple Development identity exported as dev.p12 and a
# development profile that lists the Duo (never commit either)
zsign -q -f -k dev.p12 -p "$PW" -m dev.mobileprovision -e empty.plist duosupervisor
```

`empty.plist` is a plist with an empty `<dict/>`. Dev-signed code takes the
CMS path in AMFI (amfid validates it; Developer Mode must be on) and is still
"untrusted" for the exec hook, so nothing else in the flow changes.

## Re-signing the bootstrap payload

`tools/duo-resign-payload.py <stock.tar> <outdir>` (stdlib Python, 1 s on
m1box) turns `procursus-duo-rootless-1900.tar` into
`procursus-duo-rootless-1900-adhoc.tar`: every one of the 119 Mach-Os gets a
new ad-hoc signature (v0x20400, SHA-256, 4 KiB pages, same identifier, same
code limit, file size unchanged) with **no entitlements, no requirements and
no DER blob**, and the tool writes `payload-files.sha256` (per-file, the
format the supervisor verifies) and `SHA256SUMS` (archive + list). It prints
the two `devicectl` lines that copy them into the Dopamine app's Documents.
Neither `ldid` nor `zsign` is installed on the build box, which is why the
signer is a script; `ldid -S` (no `-e`) produces the same kind of signature.

This does not make `dpkg`/`apt` work (depth 2 is still denied, and library
validation between ad-hoc dylibs is untested on the Duo, B9 §6.2(3)); it only
removes the reason AMFI has to reject the binaries outright.

## Running

launchd starts it; nobody runs it by hand on the device. The app passes:

```
duosupervisor --root /private/var/jb \
  --socket /tmp/duosupervisor.sock \
  --socket-jb /private/var/jb/run/duosupervisor.sock \
  --callback-file /tmp/duosupervisor.callback \
  --token-file <app container>/Library/Caches/duo_supervisor.token \
  --pid-file /private/var/jb/run/duosupervisor.pid \
  --log /private/var/jb/run/duosupervisor.log
```

| Argument | Meaning |
|---|---|
| `--root DIR` | jailbreak root, default `/private/var/jb` (the payload has `/var/jb` compiled in) |
| `--socket PATH` | first listener, `/tmp/duosupervisor.sock` (0666); reachable before the bootstrap exists |
| `--socket-jb PATH` | second listener, created once `/private/var/jb/run` exists |
| `--callback-file PATH` | reverse mode: when the file appears, the supervisor `connect()`s to the socket path it names (the app is the listener). Fallback if the app sandbox denies `connect()` to the first two. |
| `--token-file PATH` | 32 random bytes created by the app; every connection starts with them |
| `--allow-uids 0,501` | peer uids accepted after the token check (default `0,501`) |
| `--allow-orphan` | also offer the "orphan" exec route (fork M, M forks J and exits; J execs once reparented). No kernel write; untested on the Duo. |
| `--allow-nonroot` | host tests only: serve without uid 0 |
| `--no-token`, `--no-proof` | host tests only |
| `--version`, `--about` | print the status text and exit |

At start it verifies `getuid() == 0 && geteuid() == 0` and refuses to serve
otherwise (exit 3). When root it writes
`/private/var/mobile/Library/Logs/duo_root_proof` (0666) with `pid`, `ppid`,
`uid`, `launchd_child=1` — the same file the B8 root proof uses.

## Protocol (`src/jbsup_protocol.h`)

AF_UNIX stream, little-endian, 24-byte header (`JBS1`, version, type, payload
length, flags, seq, status), payload ≤ 4 MiB. `AUTH` (token) must come first.
Message types: `HELLO`, `ABOUT`, `STAGE_BOOTSTRAP` (archive SHA-256, then
every file against `payload-files.sha256`; `DRYRUN` / `FORCE`),
`VERIFY_BOOTSTRAP`, `BOOTSTRAP_STATUS`, `SET_MARKER` (never implicit: Sileo
reads `.procursus_strapped` as "strapped"), `EXEC`, `EXEC_RELEASE`,
`EXEC_RELEASE_WAIT`, `WAIT`, file operations (`WRITE`, `READ`, `STAT`,
`DELETE`, `MKDIR`, `CHOWN`, `CHMOD`, `SYMLINK`, `LIST_DIR`, `RENAME`),
`LOG_TAIL`, `SHUTDOWN`. `PKG_*` exist only to answer `NOT_SUPPORTED` with the
reason.

File operations are limited by an allow-list of prefixes (`/private/var/jb`,
`/tmp`, `/private/var/mobile`, …) after lexical normalization; `/etc`, `/System`,
`/private/var/db` and everything else are refused. The token is the
authentication; the allow-list is the blast-radius limit.

### The two-phase exec (depth 1)

```
app                                        supervisor
EXEC {argv, envp, flags}      ───────►     fork -> child C, parked before exec
     ◄────── {pid=C, pending=1}
krw_duo_patch_proc_ppid(C, 1)              (kwrite proc+0x20, B7/B8 API)
EXEC_RELEASE {pid=C}          ───────►     write 'g'; C execs
     ◄────── {errno, wait_status, output}
```

Between the two messages the child is stopped in `read()` and has run no
instruction of the tool. `waitpid` still works because it uses `p_pptr`.
`EXEC_DIRECT` (plain `posix_spawn`) is kept as a diagnostic and is expected to
fail with `EPERM` ("only launchd is allowed to spawn untrusted binaries").

## Limits (what works now)

Three groups, because "it compiles and the host tests pass" is not "it works on
the Duo". Labels: **[D]** shown on the Duo (iPhone19,4, 24B91034), **[S]** shown
on the host only, **[F]** firmware-derived.

| Proven on the Duo **[D]** | Built and host-tested, not yet shown on the Duo **[S]** | Not without a true SPTM bypass **[F]** |
|---|---|---|
| Terminus kernel read/write | the supervisor itself: root, unsandboxed, spawned by launchd through the RemoteCall session (`RCDuoLaunchdRequestSpawn` + `RCDuoLaunchdSpawnPersonaRoot`) | `dpkg -i` / `-r` with maintainer scripts (depth 2) |
| a RemoteCall session inside launchd: `getpid` answered 1 in pid 1 and the thread came back (2027-01-01, exit 0) | staging and verifying `/private/var/jb` from the re-signed payload | `apt-get` (spawns `/usr/lib/apt/methods/*`) |
| | any single `/var/jb` tool as root, depth 1 (the `p_ppid` shim) | shell scripts (every line is a child) |
| | file operations under the allow-list | blessing a binary: the AMFI identity byte sits in a read-only zone (`_zalloc_ro_mut`); RemoteCall stays at EL0, so there is no kernel call |
| | an honest status (`ABOUT`) | tweaks / ElleKit (needs a trust cache) |
| | | `/var/jb/Library/LaunchDaemons` (needs launchd's bootstrap tables) |
| | | anything after a reboot |

Why the supervisor is not in the first column: on the Duo, the first run of the
"root via launchd" action (the same session and request path this supervisor is
spawned through) passed its `getpid` and then stopped at its first request —
`RC DUO LAUNCHD FAIL cause=launchd:file size: malloc returned 0x0e000073bc34c000
handler=none-installed state_restored=1 reboot_required=0`, exit 5. `posix_spawn`
was never reached. The fault is in the engine's launchd-side `malloc`
(`duo_milestone.m`, owner B8), so until it is fixed the flow's spawn stage ends
with that same `cause=` and nothing is spawned.
