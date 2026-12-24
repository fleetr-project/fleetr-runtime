#!/usr/bin/env python3
"""Probe the namespace sequence `run_in_userns` performs in tests/sandbox.rs.

fleetr-runtime#34: on ubuntu-latest the bridge e2e test died with EACCES
from the `pre_exec` closure, which does not say which step failed. This
probe repeats the same steps in a forked child and reports each step's
errno, so the workflow log shows exactly where the runner refuses.

Run as root (the workflow does, via sudo): the uid/gid maps written here
are the same "0 0 1" maps the test writes. Exit 0 only if every step
succeeds.
"""

import ctypes
import errno
import os
import sys

CLONE_NEWNS = 0x00020000
CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
MS_REC = 16384
MS_PRIVATE = 1 << 18

libc = ctypes.CDLL("libc.so.6", use_errno=True)


def check(step, rc):
    if rc != 0:
        err = ctypes.get_errno()
        print(f"probe: {step}: FAILED errno={err} ({errno.errorcode.get(err, '?')}: "
              f"{os.strerror(err)})", flush=True)
        os._exit(1)
    print(f"probe: {step}: ok", flush=True)


def child():
    check("unshare(CLONE_NEWNS)", libc.unshare(CLONE_NEWNS))
    check("mount(/, MS_REC|MS_PRIVATE)",
          libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None))
    check("mount(proc, /proc)", libc.mount(b"proc", b"/proc", b"proc", 0, None))
    check("unshare(CLONE_NEWUSER)", libc.unshare(CLONE_NEWUSER))
    for path, data in [(b"/proc/self/setgroups", b"deny"),
                       (b"/proc/self/uid_map", b"0 0 1"),
                       (b"/proc/self/gid_map", b"0 0 1")]:
        try:
            with open(path, "wb") as f:
                f.write(data)
        except OSError as e:
            print(f"probe: write {path.decode()}: FAILED errno={e.errno} "
                  f"({errno.errorcode.get(e.errno, '?')}: {e.strerror})", flush=True)
            os._exit(1)
        print(f"probe: write {path.decode()}: ok", flush=True)
    check("unshare(CLONE_NEWNET)", libc.unshare(CLONE_NEWNET))
    print("probe: all steps ok", flush=True)
    os._exit(0)


def main():
    print(f"probe: uid={os.getuid()} euid={os.geteuid()}", flush=True)
    pid = os.fork()
    if pid == 0:
        child()
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    print(f"probe: child exit {code}", flush=True)
    return 0 if code == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
