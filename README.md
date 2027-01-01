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

## Root with kernel R/W only (credential-model race + exec shim)

Two further actions live in `Application/Dopamine/Exploits/terminus/rc/cred_race/`.
Both use only Terminus `krw_kreadbuf` / `krw_kwrite64_exact_noreadback`; no code
of ours ever runs at EL1, so neither is an SPTM bypass. Addresses, instruction
bytes and the frame arithmetic come from the iPhone19,4 / 24B91034 kernelcache
and are re-read through kread before any write (`duo_cred_race_patterns.h` is
generated from that kernelcache by `sptm-research/tools/b7_cred_race_patterns.py`).

- **Cred race: dry-run** — a worker thread loops `setgroups()` between two copies
  of the process' own group list, so `kauth_cred_proc_update` builds a fresh
  credential model on that thread's kernel stack on every call. The dry-run
  locates the live closure on the stack (three PAC-signed words plus a constant),
  derives `model = closure - 0xf8`, checks that the frame really holds a copy of
  the process credential, and prints the slide-adjusted addresses. Reads only.
- **Cred race: LIVE** — after an explicit confirmation, a writer thread stores
  eight zero bytes at `model + 0x18` (`cr_uid`, `cr_ruid`) until the worker sees
  `getuid() == 0`. The kernel copies the model into a new read-only credential
  and installs it into this process itself. Expected to take well under a second;
  Stop & Restore ends it. The result is uid 0 with platform/entitlement status
  unchanged.
- **Shim: dry-run / control / LIVE** — fork, hold the child on a pipe, write `1`
  into the child's `p_ppid` (`proc + 0x20`, a regular-zone field), then exec the
  binary named in the text field. The sandbox exec rule only lets launchd
  children exec non-platform binaries, so the exec'd child runs where the control
  mode fails with `EPERM`. Depth one: the child can exec untrusted binaries
  itself, its own children cannot. The child reports `getppid() == 1`.

**Status:** written against the kernelcache, host-tested (`test_core_host.c`) and
compile-checked, but not yet exercised on a device. Run the dry-runs first; they
only read kernel memory and tell you whether the frame is where the firmware puts
it before anything is written.

`setuid(getuid())` is deliberately not the trigger: on this firmware its closure
reports "unchanged" when the effective uid already equals the request, so it
never reaches `kauth_cred_alloc` and has no window at all.

Headless check of both primitives without any kernel write:

```sh
xcrun devicectl device process launch \
  --device <UDID> --terminate-existing --console --timeout 240 \
  com.opa334.Dopamine -- -root-dryrun-autorun
```

`-root-dryrun-autorun` runs `krw_init`, the credential-race dry-run and the exec
shim dry-run (the forked child never execs), then `krw_deinit`, and exits `0` only
when all succeed. The race core is unit-tested on a host:

```sh
cc -std=c11 -Wall -Wextra -Werror -I Application/Dopamine/Exploits/terminus/rc/cred_race \
   Application/Dopamine/Exploits/terminus/rc/cred_race/test_core_host.c -o /tmp/test_core && /tmp/test_core
```

## Credits

- **opa334** and the Dopamine team — [Dopamine](https://github.com/opa334/Dopamine)
- **0xjohnny & The Revealer Project** — [Terminus](https://github.com/Revealer-team/Terminus)
- **staturnzz & TheRealClarity** — [momentarius](https://github.com/staturnzz/momentarius)
- **HHNiOS** — original [Dopamine_Terminus](https://github.com/HHNiOS/Dopamine_Terminus) integration

## License

See [LICENSE.md](LICENSE.md). Terminus is GPLv3 with exceptions for Dopamine; Cyanide / other external components retain their own licenses where referenced.
