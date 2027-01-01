#!/usr/bin/env python3
"""Generate iOS-targeted .tbd stubs for the leaf system libraries.

The iOS SDK ships only the libSystem umbrella stub, but the supervisor is linked
-nostdlib against the leaf libraries: libSystem.B's libSystem_initializer calls
_container_init, and every launchd-spawned root child on 27.2.1 aborted there
("could not create xpc_pipe"). With no libSystem.B loaded there is nothing to
abort on. The install names and symbol lists come from the macOS SDK's own stubs
for those same libraries (they are the same dyld shared cache sources).
"""
import os
import re
import subprocess
import sys

NAMES = ["libsystem_kernel", "libsystem_c", "libsystem_malloc", "libsystem_pthread",
         "libsystem_platform", "libsystem_sandbox"]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "tbd"
    sdk = subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip()
    os.makedirs(out, exist_ok=True)
    for name in NAMES:
        src = os.path.join(sdk, "usr/lib/system", name + ".tbd")
        if not os.path.exists(src):
            sys.exit("missing stub " + src)
        text = open(src).read()
        text = re.sub(r"targets:\s*\[[^\]]*\]", "targets: [ arm64-ios ]", text)
        open(os.path.join(out, name + ".tbd"), "w").write(text)
    print("stubs generated in", out)


if __name__ == "__main__":
    main()
