# Dopamine + Terminus — iPhone Duo Edition

> **⚠️ Experimental Research Build — Not for Daily Use**
>
> Built on [`HHNiOS/Dopamine_Terminus`](https://github.com/HHNiOS/Dopamine_Terminus) (based on [`opa334/Dopamine`](https://github.com/opa334/Dopamine) `3.x`) and pinned to the latest [`Revealer-team/Terminus`](https://github.com/Revealer-team/Terminus) `main` (`b13ceb9300d336c7758c9d3368265a59d7bbccf7`, including the bounded KASLR memory-pressure fix from `413245e`).
>
> **Not an official Dopamine release.** For a full rootless jailbreak, always prefer official releases from opa334 and the Dopamine team.

---

## What This Fork Fixes vs. `HHNiOS/Dopamine_Terminus`

1. **Clean, valid `project.pbxproj`** — `HHNiOS`'s root commit spliced duplicate `PBX*` sections into `project.pbxproj` (254 duplicate object UUIDs, shared build phases between `momentarius` and `terminus`, and `terminus` folder-synchronization pointing into `momentarius`). This build starts from clean upstream `opa334/Dopamine@85bbf53` and adds `terminus` with **explicit, disjoint build phases and file lists** — no headermap collisions, no folder-sync cross-contamination.
2. **Terminus `.hwx` templates actually bundled** — all 12 ANE HWX templates are copied into both `terminus.framework/` and `Dopamine.app/` (main-bundle fallback lookup in `krw.m`).
3. **Builds on modern Xcode (27)** — `terminus.framework` disables header maps (`USE_HEADERMAP = NO`, fixing `libgrabkernel2`'s `#include "utils.h"` colliding with other exploits' `utils.h`), disables explicit module precompilation races (`CLANG_ENABLE_EXPLICIT_MODULES = NO`), and builds universal `arm64` + `arm64e`.
4. **Latest Terminus source sync** — `krw/`, all 12 `.hwx` models, `libgrabkernel2`, and `partial` match `Revealer-team/Terminus@ab98ffe0`; `kaslr/kaslr_slide.c` is updated to `b13ceb9`. The embedded `Partial` Objective-C class is renamed `KRWPartial` so it no longer collides with Dopamine's own copy at runtime.
5. **iPhone Duo / SPTM-aware UI + Terminus KRW Lab** — on iOS `27.0–27.2.1` devices where Terminus is supported (e.g. **iPhone Duo `iPhone19,4` on A20 Pro**), the main button becomes **“Terminus KRW”** and always opens the dedicated **Terminus KRW Lab** instead of entering the unsupported full-jailbreak flow.
   - Initializes `krw_init` with live stage logging (KASLR + ANE kernel R/W), reports `kernelBase` / `kernelSlide`, and performs a non-destructive kernel read of `MH_MAGIC_64` at the kernel base to prove read access.
   - **Stop & Restore** calls `krw_deinit()` to restore the socket queue cleanly.
   - Automatic `krw_deinit()` on leaving the screen, app backgrounding (with background-task assertion), and app termination — mirroring upstream Terminus's panic-avoidance lifecycle.
   - Removes the “Ninh Dz / Phong Gay” corner link buttons from `HHNiOS`.
6. **`momentarius` range kept at upstream `26.0.1`** — `momentarius` is A12/A13-only (`CPUFAMILY_ARM_VORTEX_TEMPEST` and `CPUFAMILY_ARM_LIGHTNING_THUNDER` only) and is not validated on iOS 27.x. It is not offered or run on A20 Pro / iPhone Duo.

---

## iPhone Duo (`iPhone19,4`, A20 Pro) Reality Check

| Layer | Status on iPhone Duo (iOS 27.0 – 27.2.1) |
|---|---|
| **Kernel R/W + KASLR (Terminus ANE)** | ✅ Supported architecture — 42-bit pointer / memory-tag path, profile-free runtime layout derivation from the exact kernelcache (`libgrabkernel2` downloads exact build from Apple via AppleDB on first run). Terminus was hardware-validated on `iPhone19,4` and on A20 Pro (`iPhone 18 Pro`). |
| **SPTM / PPL bypass** | ❌ None public for A14+ / A20 Pro on iOS 27.x. `momentarius` is **A12/A13-only**. |
| **Full Dopamine rootless jailbreak (Sileo / bootstrap / `launchdhook`)** | ❌ Cannot complete on A20 Pro without an SPTM bypass. Stock Dopamine `isSupported` disables full jailbreak on SPTM devices without a PPL/SPTM exploit; this build intentionally keeps full-jailbreak unavailable there and routes to the Terminus KRW Lab instead. |
| **Upstream Terminus apps (`Terminus.ipa`, `Demo.ipa`)** | Available from [`Revealer-team/Terminus` release `main-latest`](https://github.com/Revealer-team/Terminus/releases/tag/main-latest) (built by upstream CI from the same latest `main` commit). `Demo.ipa` includes the SpringBoard RemoteCall / Duo milestone overlay demo. |

### On-device notes

- **Physical device only**: Terminus exploits the Apple Neural Engine hardware and iOS XNU kernel. It **cannot** work in the iOS Simulator (simulators use the macOS kernel and have no ANE hardware).
- **First run**: requires internet access so Terminus can download and cache the exact `kernelcache` matching your device's build (`kern.osversion`).
- **Risk**: ANE kernel exploitation and offset/layout mismatches on unvalidated builds can cause a **kernel panic (device reboot)**. The exploits are non-persistent; rebooting returns the phone to stock iOS.

---

## Build (GitHub Actions)

Push to any branch or run **Actions → `Dopamine: build and upload`** (`workflow_dispatch`). It runs on GitHub's `xcode-27` runner with **Xcode 27.1 / iOS 27 SDK**, provisions Procursus, Theos, `trustcache`, and bootstraps, and runs `gmake NIGHTLY=1`, uploading the unsigned/ad-hoc `Dopamine.ipa` artifact.

> **Why `xcode-27` and not `macos-latest`?** `macos-latest` (`macos-26` image) defaults to Xcode 26.6 / iOS 26 SDK, where `HOST_VM_INFO64_COUNT` is not `0x68` (104). Terminus's `krw_bulk.m` hard-asserts `HOST_VM_INFO64_COUNT == 0x68` because its `host_statistics64` ANE cache primitive depends on the **iOS 27** VM statistics ABI — building against the iOS 26 SDK would fail the assert (or produce wrong runtime sizes if bypassed). Building with the iOS 27 SDK matches upstream Terminus's own CI (`runs-on: xcode-27`).

Sign with an Apple Development certificate and a provisioning profile covering your device UDID (AltStore, Sideloadly, or `codesign` + `devicectl device install app`).

## Headless on-device verification

After installing the signed app, the Terminus lab can run without screen taps:

```sh
xcrun devicectl device process launch \
  --device <UDID> --terminate-existing --console --timeout 240 \
  com.opa334.Dopamine -- -terminus-autorun
```

Autorun performs `krw_init`, verifies a four-byte `MH_MAGIC_64` read at the runtime kernel base, runs `krw_deinit`, and exits `0` only when initialization, verification, and cleanup all succeed. It writes `Documents/terminus_autorun.log` in Dopamine's data container.

Verified on a physical **iPhone Duo (`iPhone19,4`), iOS 27.2.1 (`24B91034`)**: Terminus selected its stable socket carrier, the kernel-header read returned `0xfeedfacf`, deinitialization returned `0`, and the app exited `0`. This validates native Dopamine → Terminus kernel R/W; it does **not** imply that the full rootless jailbreak is available.

## RemoteCall (Duo)

The KRW Lab now also embeds Terminus's own RemoteCall engine from
[`Revealer-team/Terminus@ab98ffe0`](https://github.com/Revealer-team/Terminus)
(`demo/app`: `demo_target`, `remotecall/duo_milestone`, `remotecall/duo_worker_io`,
`rc_compat`, `bulk_session_lease`, `remotecall`, vendored under
`Application/Dopamine/Exploits/terminus/rc/`). It resolves the live 42-bit Duo
layout from the running kernel — PID hash → proc → task → thread/`thread_ro`
relationships — instead of hardcoded per-build offsets.

Two new actions become available once KRW is active:

- **RC: SpringBoard getpid** — attaches the Duo worker I/O, performs one
  cross-process `getpid()` in SpringBoard, restores the target, and logs the
  remote PID.
- **RC: Overlay demo** — the full Terminus RemoteCall overlay milestone.

Headless RemoteCall verification (no screen taps):

```sh
xcrun devicectl device process launch \
  --device <UDID> --terminate-existing --console --timeout 240 \
  com.opa334.Dopamine -- -rc-autorun
```

`-rc-autorun` runs `krw_init`, verifies the kernel-header read, resolves the
Duo layout, performs the SpringBoard `getpid` RemoteCall, runs `krw_deinit`,
and exits `0` only when every stage succeeds. Progress is logged to
`Documents/terminus_autorun.log` and to the launch console.

## Root via launchd (pid 1)

The KRW Lab has four more actions. They use the same RemoteCall engine but
target **launchd**, which is uid 0 and unsandboxed, so a `posix_spawn`
executed inside it creates a root, unsandboxed child whose parent is pid 1.
On iOS 27.2.1 the Sandbox exec hook only lets an untrusted (ad-hoc or
development-signed) image run when the new process' `p_ppid` is 1, so this is
also the only way to start any such binary in Developer Mode. The launchd
mechanics are ported from [`odiecay/terminus-probe`](https://github.com/odiecay/terminus-probe)
(`8cee2f0`, `f51c077`, `2e00334`): a `bootstrap_look_up` "poke" keeps launchd
busy, a busy non-main worker thread is preferred over its main thread, a
worker that exits takes the handler with it, and root helpers get a persona
override.

**Which thread gets parked.** Device data from the first Duo run
(`24B91034`): launchd's worker pool rotates completely within 15–70 s and one
thread slot was reused by a new thread at the same address with a new tag;
only launchd's main thread persisted. The default policy is therefore
`stable`: the thread list is sampled twice, 100 ms apart, and the non-main
thread whose `thread_ro` and `ctid` are unchanged is taken (lowest list index
first); when no worker is stable, the main thread. The chosen thread is
confirmed once more before the first write to launchd, and again once it is
parked. The poke runs for the whole session so the thread has no idle period
in which to exit. `-launchd-thread-policy=main` parks the main thread
directly (it cannot exit, but launchd services nothing while it is parked);
`-launchd-thread-policy=active-worker` is odiecay's policy.

| Action | What it does | Writes to the kernel? |
|---|---|---|
| **launchd dry-run (resolve only)** | Resolves pid 1 through the PID hash, proves it is launchd (`p_pid` field and name), lists its threads, translates every shared-cache function into launchd's slide, resolves launchd's children list, prints every address. | No |
| **RC: launchd getpid** | Parks a launchd thread with the guard exception, calls `getpid` inside launchd and requires the answer `1`, restores everything. | Same fields as the SpringBoard `getpid` |
| **Root via launchd (posix_spawn)** | Removes stale proof files inside launchd, runs `posix_spawn("/bin/sh", {"sh","-c",script})` from launchd with persona 99 / uid 0 / gid 0, then verifies the proof through launchd and from the app. | Same, one more session |
| **Sandbox token (launchd-issued)** | Runs `sandbox_extension_issue_file("com.apple.app-sandbox.read-write", "/")` inside launchd, writes the token into the app container and consumes it in the app (`sandbox_extension_consume`). | Same, one session |

The proof script is `Documents/duo_root_script.sh` (written on first run,
edit freely, under 3000 bytes; `@@APP_DOCUMENTS@@` is replaced with the
app's Documents directory). By default it writes
`/private/var/mobile/Library/Logs/duo_root_proof` (mode 0666) and
`/var/mobile/duo_root_marker`, and copies the proof into the app's
Documents directory, which is the only copy the sandboxed app can read
before a token is consumed.

**Run them in this order, and reboot the device before each one.** A session
that fails half-way can leave launchd's thread parked or pointing at this
app's exception port; the engine then refuses further RemoteCalls and logs
`reboot_required=1`. Nothing is persistent: a reboot returns the phone to
stock iOS.

Headless:

```sh
xcrun devicectl device process launch --device <UDID> --terminate-existing --console --timeout 240 \
  com.opa334.Dopamine -- -launchd-dryrun-autorun    # resolve only, exit 0 = layout understood
xcrun devicectl device process launch --device <UDID> --terminate-existing --console --timeout 240 \
  com.opa334.Dopamine -- -launchd-getpid-autorun    # one getpid inside launchd
# every launchd autorun accepts -launchd-thread-policy=stable|main|active-worker
xcrun devicectl device process launch --device <UDID> --terminate-existing --console --timeout 240 \
  com.opa334.Dopamine -- -launchd-autorun           # root proof
xcrun devicectl device process launch --device <UDID> --terminate-existing --console --timeout 240 \
  com.opa334.Dopamine -- -launchd-token-autorun     # launchd-issued sandbox token
```

Each runs `krw_init`, resolves the layout, performs the action, runs
`krw_deinit` and exits `0` only when everything succeeded.

### Expected log lines (root proof)

```
RC DUO LAUNCHD THREADS valid=N listed=N second_sample=N policy=stable chosen_list_index=K
RC DUO LAUNCHD TARGET pid=1 proc=0x… task=0x… thread=0x… … threads=N self_slide=0x… target_slide=0x… getpid=0x… posix_spawn=0x…
RC DUO LAUNCHD HANDLER actions=0x… ports_clear=1 stale_provenance=0
RC DUO LAUNCHD REVALIDATE phase=pre-arm present=1 ctid=0x… tro=same result=ok
RC DUO LAUNCHD CHILDREN p_sibling=+0x… p_children=+0x… p_ppid=+0x20
RC DUO ARM COMPLETE helper_result=0x0 mode=queued-worker …
RC DUO LAUNCHD TRAP exception=12 pc=0x… (libsystem_malloc.dylib:…+0x…) lr=0x… sp=0x… flags=1
RC DUO LAUNCHD REVALIDATE phase=post-trap present=1 ctid=0x… tro=replaced-by-install result=ok

RC DUO LAUNCHD RESULT function=getpid value=1 expected=1
RC DUO LAUNCHD PTR label=launchd:unlink tagged=0x0e000073bc34c000 untagged=0x000073bc34c000 tag=0x0e form=tagged
RC DUO LAUNCHD BUFFER label=launchd:unlink method=malloc tagged=0x0e… untagged=0x… tag=0x0e size=0x240 mapping=[0x…,0x…) map_tag=0x00 protection=0x3 alias=1 visited=… result=ok
RC DUO LAUNCHD UNLINK path=/private/var/mobile/Library/Logs/duo_root_proof ret=-1
RC ROOT SPAWN persona=0 persona_uid=0 persona_gid=0
RC ROOT SPAWN path=/bin/sh flags=0x4 ret=0
RC DUO LAUNCHD CHILD new proc=0x… pid=… name_match=1
RC DUO LAUNCHD RESTORE verified=1 repeat_exception=0
RC DUO LAUNCHD HANDLER cleared=1 …
RC DUO LAUNCHD PASS pid=1 thread=0x… requests=3 …
launchd root proof: PASS local_copy=1 uid0_in_copy=1 access=0 size=… marker_access=0
```

Before the thread is chosen, every session also prints the map layout it will use to
validate remote buffers (`RC DUO LAUNCHD MAPPROBE kind=stack|mmap|malloc|code …`,
`RC DUO LAUNCHD MAPLAYOUT … result=ok`, `RC DUO LAUNCHD MAP launchd_map=0x… entries=N …`).

**Tagged remote pointers.** On the Duo (24B91034) the pointer `malloc` returns inside
launchd carries a tag in bits 59–56 (`0x0e000073bc34c000` on one allocation,
`0x0b000073bc34c280` on another): the ARM MTE pointer form. `libsystem_malloc` of this
build writes it — its `__text` holds 187 MTE instructions, and every allocation ends in
`ldg / gmi / irg` (read the block's tag, add it to an exclusion mask `0xaaab` for an even
block index or `0xd555` for an odd one, draw a random allowed tag) followed by `stg`/`st2g`,
which tag the memory itself. It is Apple's xzone allocator scheme: the tag is random within
its parity class, `0x0` and `0xf` are never used, and no tag value is special-cased. Because
the memory is tagged, the value exactly as returned is the only safe one inside launchd, so
every call made there keeps it. The engine never touches a remote buffer from the kernel
side (all writes are remote `setjmp` spills), so the untagged address (`& 0x00ffffffffffffff`)
has one purpose: launchd's own `vm_map` must show it as writable malloc memory before the
first spill. The `vm_map` layout (`task->map` +0x28, list header, `vm_map_entry`) is taken
from XNU-12377 and confirmed read-only on this app's own map first (stack, `mmap`, `malloc`
and shared-cache probes must all come out with their known protections); a session with
requests stops before arming if that fails. launchd's map is walked once per mapping and
later buffers inside a proven mapping are accepted from that. Should `malloc`'s value ever
be refused, an anonymous `mmap` inside launchd is tried and proven the same way. Every
pointer returned inside launchd is logged as `RC DUO LAUNCHD PTR … tagged=… untagged=… tag=…
form=plain|tagged`, every buffer as `RC DUO LAUNCHD BUFFER … method=malloc|mmap … result=ok`.

### Failure signatures

Every failed session prints `RC DUO LAUNCHD ABORT cause=…` first and ends with
`RC DUO LAUNCHD FAIL cause=… handler=… state_restored=… reboot_required=…`.

| Log line | Meaning |
|---|---|
| `launchd:getpid: dispatch setup failed, nothing ran in launchd (… was not in the expected local shared cache)` | First Duo run, 2027-01-01: the dispatcher was handed an already-translated launchd address. Fixed; the call table now holds this app's addresses and the dispatcher translates them. Nothing had executed in launchd. |
| `launchd thread rotated before arming; nothing was installed` | The chosen worker changed between selection and the first write. The session stopped before touching launchd; run it again. |
| `launchd did not take the guard trap within … ms (… pokes)` | The chosen thread never returned to user mode with the AST. The arm words are put back and the handler is retired through XNU. |
| `handler=gone-with-thread reboot_required=0` | A worker exited and took the exception action with it (observed on the Duo: the handler had vanished 70 s later). Nothing remains; no reboot needed. |
| `handler=retained-on-live-thread reboot_required=1` (`RC DUO LAUNCHD CLEANUP handler_retained=1 live_thread=1`) | The null-port rotation did not complete on a thread that is still alive. Keep this app open until the reboot. |
| `RC DUO LAUNCHD CLEANUP reply_failed=…` | The parked thread's state could not be put back. Keep the app open and reboot. |
| `first trap was not the injected EXC_GUARD` | Another exception arrived first; the state is put back unchanged. |
| `launchd did not deliver canonical NO_PTRAUTH state` | The kernel signed the state; nothing is dispatched and the state is put back. |
| `remote getpid inside launchd returned X, expected 1` | The thread did not belong to launchd or the layout is stale. State put back; do not continue. |
| `RC ROOT SPAWN … ret=1` / `ret=2` | `posix_spawn` returned `EPERM` / `ENOENT`. `EPERM` with "only launchd is allowed to spawn untrusted binaries" in the kernel log means the image is not platform and the spawner was not trusted; otherwise check launch constraints. `ENOENT` is a wrong path. |
| `AMFI: … bailing out because of restricted entitlements` in the kernel log | The spawned binary claims entitlements it cannot validate (the stock Procursus payload does). Re-sign with empty entitlements. |
| `launchd's children list cannot be resolved` / `p_sibling was not found` | This app is not a direct child of launchd (a wrapper launched it); spawns still work but the pid is not reported and suspended children cannot be resumed. |
| `RC DUO LAUNCHD CHILD ambiguous matches` | Another process with the same image name appeared as a launchd child in the same window. The child runs; its pid is unknown. |
| `final restore was rejected` | The kernel refused the state reply. Keep the app open, reboot. |
| `RC DUO LAUNCHD ACTIVE_OFFSETS … valid=0` | odiecay's active-thread offsets did not validate on this kernel (first Duo run). The active-worker policy then falls back to the oldest worker; `stable` does not need them. |
| `launchd:<request>: malloc returned 0x0e000073bc34c000` / `0x0b000073bc34c280` | Duo runs of 2027-01-01 (`ad102e0`): the engine's own check refused the MTE-tagged pointer. The `malloc` had run; nothing was written; state restored and handler cleared (`reboot_required=0`). Fixed: tagged pointers are accepted and proven against launchd's map. |
| `launchd:<request>: launchd returned 0x…, which is not a 39-bit user address with an optional top-byte tag` | The value is 0, above the 39-bit space, not 16-byte aligned, or has bits set between bit 39 and the tag byte. Nothing was written into launchd. |
| `task+0x28 does not hold this app's vm_map (…)` / `no vm_map_entry layout (… probes) explains this app's own mappings` / `launchd's task+0x28 is not a user map like this app's` | The map layout could not be confirmed on this build (read-only checks on this app's own map). With requests the session stops before arming; a `getpid`-only session continues and only reports it. |
| `launchd:<request>: 0x… is not mapped` / `mapping […,…) offers protection 0x…, needed 0x3` / `lies in a mapping tagged N, not in malloc memory` / `mapping […] carries top byte 0x…, the returned pointer 0x… has 0x…` | `malloc` in launchd returned something its own map does not show as writable malloc memory. The buffer is not used; the session ends cleanly. |
| `launchd:<request>: the map changed during the walk` / `entry … is malformed` / `the entry list is longer than its count` | launchd's map was inconsistent while it was read (it is not parked until the trap). A changed map is walked again twice; the session stops if it never settles. |
| Kernel panic, MTE/tag fault, during `RC DUO LAUNCHD THREAD index=…` | A transient launchd worker exited while its fields were being read; its slot is reused with a new tag. Reboot and use `-launchd-thread-policy=main`. |

### For a supervisor, not only a script

`krw_duo_launchd_session()` in `Exploits/terminus/rc/remotecall/duo_milestone.h`
takes a list of requests (`posix_spawn` with flags for
`POSIX_SPAWN_START_SUSPENDED`, a new process group and the persona override,
optional `sandbox_spawnattrs`, `access`, file size, `unlink`, and
launchd-issued sandbox tokens) and runs them in one parked session, so a
future supervisor can be started by path, argv and envp. A supervisor that
must start untrusted grandchildren itself has two options on this build: be
blessed through `_zalloc_ro_mut` (needs a kernel call), or fork, let the child
wait, have the KRW owner set the child's `p_ppid` to 1 with
`krw_duo_patch_proc_ppid()`, and only then exec (see
`notes/swarm/B9-unsigned-exec.md` §5.3). Signing: empty entitlements, ad-hoc
or one Apple Development identity.

## Jailbreak (Duo, SPTM-free)

The KRW Lab has a fourth block, **"Jailbreak (Duo, SPTM-free)"**, for what is
possible on 27.2.1 without an SPTM bypass. It is a staged flow around one
root process, `duosupervisor` ([`BaseBin/duosupervisor`](BaseBin/duosupervisor/README.md)),
that launchd starts through the RemoteCall session above.

```
Start KRW ─► sandbox token ─► launchd dry-run ─► spawn supervisor ─► bootstrap ─► status
   (KRW Lab)   (launchd issues   (resolve only)    (posix_spawn inside   (re-signed    (about,
                a / read-write    no writes)        launchd, persona      payload into  proof file)
                token; the app                      root: uid 0, parent   /private/var/jb,
                consumes it)                        pid 1)                SHA-256 checked)
```

| Button | What it does | Kernel writes |
|---|---|---|
| **dry-run validator** | Checks every prerequisite without spawning anything: KRW, Duo layout (reads), the bundled supervisor's signature (must carry no entitlements), the re-signed payload in `Documents` against `SHA256SUMS`, the token, whether a supervisor already answers, the proof file, `/private/var/jb`. | none |
| **run full flow** | The chain above; stops at the first failure. | the launchd sessions (as above) |
| **root exec test** | Baseline: a plain spawn by the supervisor is denied (`JBSUP_E_NOT_LAUNCHD_PARENT`). Then `/var/jb/usr/bin/id` runs as root through the two-phase shim: the supervisor forks and parks the child, the app rewrites the child's `p_ppid` to 1 with `krw_duo_patch_proc_ppid`, the child execs. Expect `uid=0(root)`. | one 32-bit write to `proc+0x20` |
| **status** | `about` from the supervisor, bootstrap status, the proof file. | none |

Headless: `-duo-jb-dryrun-autorun` (validator, exit 0 when nothing fails) and
`-duo-jb-autorun` (full flow; exit 0 only when the supervisor answered and
`/private/var/jb` is verified).

### What works now, and what does not

Three groups, because "it builds and the host tests pass" is not "it works on
the Duo". **[D]** shown on the Duo (iPhone19,4, 24B91034), **[S]** built and
host-tested only, **[F]** firmware-derived.

| Proven on the Duo **[D]** | Built, not yet shown on the Duo **[S]** | Not without a true SPTM bypass **[F]** |
|---|---|---|
| Terminus kernel read/write | root, unsandboxed supervisor spawned by launchd (`RCDuoLaunchdRequestSpawn` + `RCDuoLaunchdSpawnPersonaRoot`) | `dpkg -i`/`-r` with maintainer scripts, `apt-get`, shell scripts: whatever a tool spawns itself is denied ("only launchd is allowed to spawn untrusted binaries") |
| a RemoteCall session inside launchd: `getpid` answered 1 in pid 1 and the thread came back (2027-01-01, exit 0) | `/private/var/jb` staged from the re-signed payload, SHA-256 verified | blessing a binary (the AMFI identity byte sits in a read-only zone, `_zalloc_ro_mut`; RemoteCall is EL0-only, so there is no kernel call) |
| | single `/var/jb` tools as root, depth 1 | tweaks / ElleKit (trust cache), `/var/jb/Library/LaunchDaemons` |
| | file read/write under `/var/jb`, `/tmp`, `/var/mobile` through the supervisor | anything surviving a reboot |

The supervisor is in the middle column on purpose. On the Duo, the first run of
the "root via launchd" action — the same session and request path this
supervisor is spawned through — passed its `getpid` and stopped at its first
request: `RC DUO LAUNCHD FAIL cause=launchd:file size: malloc returned
0x0e000073bc34c000 handler=none-installed state_restored=1 reboot_required=0`
(exit 5). `posix_spawn` was never reached. Until the engine's launchd-side
`malloc` is fixed (`duo_milestone.m`), the flow's spawn stage ends with that
`cause=` and nothing is spawned.

The rule behind the right column (B9 §2): the Sandbox exec hook is evaluated
on the **spawner**. launchd is trusted; the supervisor is not, so each of its
children gets `p_ppid = 1` written by the app before it execs; a tool's own
children get nothing. Library validation between ad-hoc dylibs is untested on
the Duo (B9 §6.2), which is another reason `dpkg` is not claimed.

### One-time preparation

```sh
# 1. Build the supervisor (CI does this with make -C BaseBin; ad-hoc, NO entitlements)
make -C BaseBin/duosupervisor            # iOS, needs Xcode + ldid
make -C BaseBin/duosupervisor -f Makefile.host test   # host tests (Linux/macOS)

# 2. Re-sign the Procursus payload without entitlements (B9 §6.1), then push it
python3 BaseBin/duosupervisor/tools/duo-resign-payload.py \
   <procursus-duo-rootless-1900.tar> BaseBin/duosupervisor/payload
xcrun devicectl device copy to --device <UDID> --domain-type appDataContainer \
   --domain-identifier com.opa334.Dopamine --source BaseBin/duosupervisor/payload/procursus-duo-rootless-1900-adhoc.tar \
   --destination Documents/procursus-duo-rootless-1900-adhoc.tar
xcrun devicectl device copy to --device <UDID> --domain-type appDataContainer \
   --domain-identifier com.opa334.Dopamine --source BaseBin/duosupervisor/payload/payload-files.sha256 \
   --destination Documents/payload-files.sha256
cp BaseBin/duosupervisor/payload/SHA256SUMS <same way, Documents/SHA256SUMS>
```

The token file (`Library/Caches/duo_supervisor.token` in the app container)
and the supervisor copy (`Documents/duosupervisor`, 0755) are made by the flow.

### Failure signatures

| Log line | Meaning |
|---|---|
| `[check] FAIL supervisor binary: carries an entitlements blob` | The supervisor was signed with entitlements; rebuild with `make -C BaseBin/duosupervisor` (`ldid -Cadhoc -s`). |
| `[check] FAIL re-signed payload: … does NOT match SHA256SUMS` | Push the tarball produced by the re-sign tool, with its `SHA256SUMS`. |
| `the supervisor rejected the token` | A supervisor from an earlier app run is still alive with the old token. Reboot (nothing is persistent), or let the flow fail and reboot. |
| `posix_spawn inside launchd returned 1` / `2` | `EPERM`: AMFI refused the image (entitlements) or the sandbox hook denied it; `ENOENT`: wrong path. The copy in `Documents` is chmod 0755 by the flow. |
| `exec diagnostic: … status -3` | Expected: a plain spawn by the supervisor is denied. `status 0` here would mean the hook did not fire (unexpected on 24B91034). |
| `execve failed inside the child: Operation not permitted` | The `p_ppid` rewrite did not take effect; check the `RC DUO PATCH_PPID` line before it. |
| `connect: Operation not permitted (sandbox); trying the callback fallback` | The app sandbox denies `connect()`; the supervisor connects to a listener in the app container instead. |

## Credits

- **opa334** and the Dopamine team — [Dopamine](https://github.com/opa334/Dopamine)
- **0xjohnny & The Revealer Project** — [Terminus](https://github.com/Revealer-team/Terminus)
- **staturnzz & TheRealClarity** — [momentarius](https://github.com/staturnzz/momentarius)
- **HHNiOS** — original [Dopamine_Terminus](https://github.com/HHNiOS/Dopamine_Terminus) integration

## License

See [LICENSE.md](LICENSE.md). Terminus is GPLv3 with exceptions for Dopamine; Cyanide / other external components retain their own licenses where referenced.
