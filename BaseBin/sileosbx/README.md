# libsileosbx (BaseBin/sileosbx)

The Sileo-side half of the **sidestep path** for the Duo (iPhone19,4 / A20 Pro,
iOS 27.2.1 24B91034): Sileo installed and showing its UI — with no root
process at all, or with the rooted supervisor when one is running. Pure C,
libSystem only, no entitlements.

## Why it exists

Sileo is a normal development-signed, sandboxed app, so it cannot read
`/var/jb` or `/private/var/mobile/Library/Sileo` on its own. What opens those
paths is proven on the Duo (2027-01-01): launchd (uid 0, unsandboxed) issues a
`com.apple.app-sandbox.read-write` token for `/` from inside a RemoteCall
session, and a process that consumes it can read and write under
`/private/var`. The Dopamine app has launchd issue a second token for Sileo
and leaves it in Sileo's data container; this dylib is loaded into Sileo at
process start and consumes it.

How `/private/var/jb` came to exist does not matter to this half: either the
Dopamine app unpacked the bootstrap itself as mobile (`-duo-sidestep-autorun`,
in-app path), or a rooted supervisor did (`-duo-sidestep-path=supervisor`;
K3, notes/swarm/K3-launchd-deadlock.md: pre-launch the supervisor as its own
dev-signed app, never exec a vnode without a cs_blob inside a session, reboot
after a session that hung).

## What it does at load (constructor, then nothing else)

1. reads `$HOME/Library/Caches/duo_sileo_tokens` (the Dopamine flow writes it
   into Sileo's own data container; one token per line, `#` comments allowed)
2. calls `sandbox_extension_consume` on each line; a handle > 0 is a success
   (the consumer handle is an integer: the first one answered 1 on the Duo) and
   is kept for the life of the process (releasing it revokes the extension)
3. points `/private/var/mobile/Library/Sileo` at `$HOME/Library/Sileo`
   (creating `Library/Sileo/Database`). With `/var/jb/.procursus_strapped`
   present Sileo prefixes its cache directory with `/var/jb` and the container
   UUID changes on every reinstall, so the link is re-pointed at every launch.
   Only a symlink is ever replaced; a real directory there is left alone
4. appends one line per step to `$HOME/Library/Caches/libsileosbx.log`

No hooks, no threads, no exec, no `posix_spawn`. A failure is logged and
Sileo continues (it then runs like an unjailbroken Sileo).

Sileo -> dpkg/apt: **EPERM on the in-app path.** On 27.2.1 the kernel's exec
hook only lets launchd spawn untrusted binaries ("only launchd is allowed to
spawn untrusted binaries", `Sandbox::hook..execve` 0xfffffe000a97c4cc); no
sandbox token changes that. **With the rooted supervisor running the problem
is solved by routing through its `JBSUP_MSG_PKG_*` messages**
(BaseBin/duosupervisor/src/jbsup_protocol.h: PKG_INSTALL, PKG_REMOVE,
PKG_CONFIGURE_ALL, PKG_QUERY): the supervisor, a launchd child, is the
trusted spawner, so Sileo's package operations go to the socket instead of
`posix_spawn`. The status view of the flow probes `PKG_QUERY` against a
connected supervisor. Still open on that route: the server side answers
`NOT_SUPPORTED` until its package operations land, the Sileo side needs a
`posix_spawn` interposer for `/var/jb/usr/bin/{dpkg,apt-get,…}` (stock Sileo
spawns with persona 99 in `spawnAsRoot`), and depth 2 (maintainer scripts,
apt methods) is denied even for the supervisor (B10).

## Build

```sh
make                      # iOS: ./libsileosbx.dylib (arm64 + arm64e), ad-hoc, NO entitlements (Xcode + ldid)
make -f Makefile.host      # Linux/macOS: syntax check only
```

`make -C BaseBin` (what the app's build and CI run) builds it as a `.PHONY`
subproject. It is **not** a basebin component: nothing Dopamine runs loads it.

## Getting it into Sileo: `tools/sileo_prep.py`

`tools/sileo_prep.py` (python3 stdlib; Mac, CI or Linux) turns the Procursus
rootless Sileo deb into a `Sileo.app` that is ready for the development
signature:

```
python3 BaseBin/sileosbx/tools/sileo_prep.py --out build/sidestep --ipa
```

1. unpacks `org.coolstar.sileo_2.5.1_iphoneos-arm64.deb` (sha256 pinned;
   default `Application/Dopamine/Resources/sileo.deb`, which is byte-identical
   to apt.procurs.us) -> `Sileo.app`
2. copies **liblzma.5**, **libzstd.1** and **libiosexec.1** from their Procursus
   debs (sha256 pinned) into `Sileo.app/Frameworks/`: Sileo links
   `@rpath/liblzma.5.dylib` and `@rpath/libzstd.1.dylib`, and both of those
   link `@rpath/libiosexec.1.dylib`. Sileo's own rpaths are `/usr/lib/swift`,
   `/opt/procursus/lib`, `/var/jb/usr/local/lib`, `/var/jb/usr/lib` and
   `/usr/lib/libswift/stable`: nothing reachable from its sandbox at dyld
   time, and the bootstrap's copies are ad-hoc signed (library validation
   would kill Sileo)
3. removes those three rpaths and adds `@executable_path/Frameworks`, copies
   `libsileosbx.dylib` into `Frameworks/`, and adds
   `LC_LOAD_DYLIB @executable_path/Frameworks/libsileosbx.dylib` to the Sileo
   executable (inside the header padding; 68 -> 67 load commands)
4. removes `giveMeRoot` (iOS < 13 helper carrying `platform-application` and
   `skip-library-validation`) and the stale `_CodeSignature`
5. writes `Sileo.entitlements.plist` (the four keys a wildcard Apple
   Development profile grants, `TEAMID` placeholder), `SHA256SUMS`,
   `prep-report.txt`, `README-sign.md`, and with `--ipa` `Sileo-sidestep.ipa`
6. ad-hoc signs every Mach-O with `ldid` when it is on PATH (CI), never with
   an identity: that is the Mac's step

## What Sileo 2.5.1 asks for, and what the wildcard profile can grant

Sileo's original signature carries 30+ entitlements. The KPQZZ39286 wildcard
Apple Development profile grants only:

| key | value |
|---|---|
| `application-identifier` | `KPQZZ39286.org.coolstar.SileoStore` |
| `com.apple.developer.team-identifier` | `KPQZZ39286` |
| `get-task-allow` | `true` (development) |
| `keychain-access-groups` | `KPQZZ39286.org.coolstar.SileoStore` (or `KPQZZ39286.*`) |

and cannot grant the rest: `platform-application`, `com.apple.private.security.no-sandbox`,
`no-container`, `container = false`, `container-required = false`, every
`com.apple.private.xpc.launchd.*` / `persona-*` / `amfi.can-allow-non-platform` /
`domain-extension` / `system-mount-authority` / `get-movable-control-port`,
`com.apple.security.exception.files.absolute-path.read-write` (the `/`,
`/var/` list), `com.apple.security.exception.mach-lookup.global-name`,
`com.apple.security.iokit-user-client-class`, `task_for_pid-allow`,
`com.apple.system-task-ports(.token).control`,
`com.apple.developer.networking.multipath`. None of them is needed for the UI:
the sandbox tokens replace the path exceptions, and the rest only matter for
spawning as root (which is EPERM anyway).

## The Mac runbook (`sign_and_install.sh` is the orchestrator's)

CI's `Dopamine` artifact on branch `duo-sidestep` carries `Application/Dopamine.ipa`
and `build/sidestep/{Sileo-sidestep.ipa,Sileo.entitlements.plist,README-sign.md,prep-report.txt}`.
For the second app the script must:

```sh
TEAMID=KPQZZ39286
sed "s/TEAMID/$TEAMID/g" Sileo.entitlements.plist > Sileo.entitlements.team.plist
# zsign (as for Dopamine): -e replaces the entitlements, -b sets the bundle id,
# the profile is embedded, Frameworks/*.dylib are re-signed with the same Team ID
zsign -f -k ./.sign/pkey.p12 -p "$PW" -m ./.sign/development.cer \
      -b org.coolstar.SileoStore -m ./.sign/profile.mobileprovision \
      -e Sileo.entitlements.team.plist -o Sileo.signed.ipa Sileo-sidestep.ipa
xcrun devicectl device install app --device "$UDID" Sileo.signed.ipa
```

codesign variant (every dylib needs the same Team ID as the executable):

```sh
IDENTITY="Apple Development: <name> (KPQZZ39286)"        # security find-identity -v -p codesigning
rm -rf Sileo.app/_CodeSignature
cp <wildcard>.mobileprovision Sileo.app/embedded.mobileprovision
for f in Sileo.app/Frameworks/*.dylib; do codesign -f -s "$IDENTITY" --timestamp=none "$f" || exit 1; done
codesign -f -s "$IDENTITY" --timestamp=none --entitlements Sileo.entitlements.team.plist Sileo.app
codesign --verify --deep --strict Sileo.app
rm -rf Payload && mkdir Payload && mv Sileo.app Payload && zip -qr Sileo.signed.ipa Payload
```

Then, after the Dopamine flow ran (it writes the tokens file into Sileo's
container):

```sh
xcrun devicectl device process launch --device "$UDID" --terminate-existing org.coolstar.SileoStore
```

Fallback when the load command is not wanted (needs `get-task-allow`):

```sh
xcrun devicectl device process launch --device "$UDID" --terminate-existing \
    --environment-variables '{"DYLD_INSERT_LIBRARIES":"@executable_path/Frameworks/libsileosbx.dylib"}' \
    org.coolstar.SileoStore
```

Proof: `Library/Caches/libsileosbx.log` in Sileo's container (`devicectl device
copy from --domain-type appDataContainer --domain-identifier org.coolstar.SileoStore`),
and `Documents/duo_sidestep_report.txt` in Dopamine's.

## Expected, and not expected

| Expected [M] | Not expected |
|---|---|
| Sileo launches, Featured page and Sources tab render, `sileo.sqlite3` is created under its container's `Library/Sileo/Database` | in-app path: source refresh, installs, removals return EPERM; supervisor path: they go through `PKG_*` (server side / Sileo proxy = next piece) |
| Sources list shows Procursus, Chariz, Havoc (seeded) | tweaks, ElleKit, LaunchDaemons, anything after a reboot |
| log: `token: consumed handle=N`, `link ... already points at` / `repaired` | |

Validated so far on the host only [S]: `cc -Wall -Wextra` clean, the prep tool
end to end on the real debs, the tar reader on the real bootstrap. Not yet run
on the Duo [D]: everything above.
