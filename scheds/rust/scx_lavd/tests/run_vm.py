#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Run LAVD's privileged regressions in an unprivileged disposable KVM guest.

The guest receives only its kernel, init, test executable and shared libraries.
It has no network or host filesystem mounts. No host scheduler is attached.
"""

import argparse
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def test_binary(repo):
    build = subprocess.run(
        ["cargo", "test", "-p", "scx_lavd", "--no-run",
         "--message-format=json"],
        cwd=repo, text=True, stdout=subprocess.PIPE, check=True,
    )
    for line in build.stdout.splitlines():
        artifact = json.loads(line)
        if (artifact.get("reason") == "compiler-artifact"
                and artifact.get("profile", {}).get("test")
                and artifact.get("target", {}).get("name") == "scx_lavd"
                and artifact.get("executable")):
            return Path(artifact["executable"])
    raise RuntimeError("Cargo did not produce the LAVD test executable")


def initramfs(root, output):
    # The newc archive includes generated files only, with stable ownership.
    paths = sorted(root.rglob("*"))
    with gzip.open(output, "wb", compresslevel=1) as archive:
        for inode, path in enumerate(paths + [None], 1):
            name = (str(path.relative_to(root)) if path else "TRAILER!!!")
            data = path.read_bytes() if path and path.is_file() else b""
            mode = path.stat().st_mode if path else 0
            encoded = name.encode() + b"\0"
            fields = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0,
                      len(encoded), 0]
            header = b"070701" + "".join(f"{x:08x}" for x in fields).encode()
            archive.write(header + encoded)
            archive.write(b"\0" * (-(len(header) + len(encoded)) % 4))
            archive.write(data)
            archive.write(b"\0" * (-len(data) % 4))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path,
                        help="Readable sched_ext kernel with BPF IRQ kfuncs")
    parser.add_argument("--binary", type=Path,
                        help="Reuse an already built LAVD test executable")
    parser.add_argument("--log", type=Path,
                        default=Path(tempfile.gettempdir()) / "lavd-vm.log")
    parser.add_argument("--timeout", type=int, default=240)
    parser.add_argument("--filter", default="soft_affinity",
                        help="Rust test name filter for ignored guest tests")
    args = parser.parse_args()
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        parser.error("/dev/kvm must be accessible without host elevation")
    tests = Path(__file__).resolve().parent
    repo = tests.parents[3]
    binary = args.binary.resolve() if args.binary else test_binary(repo)

    with tempfile.TemporaryDirectory(prefix="lavd-vm-") as scratch:
        scratch = Path(scratch)
        root = scratch / "root"
        root.mkdir()
        (root / "test-filter").write_text(args.filter)
        shutil.copy2(binary, root / "lavd-tests")
        subprocess.run(["cc", "-static", "-O2", "-Wall", "-Wextra",
                        "-o", str(root / "init"), str(tests / "vm_init.c")],
                       check=True)
        dependencies = subprocess.check_output(["ldd", str(binary)], text=True)
        for source in set(re.findall(r"(/[\w./+-]+)", dependencies)):
            source = Path(source)
            target = root / source.relative_to("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        image = scratch / "initramfs.gz"
        initramfs(root, image)
        command = [
            "qemu-system-x86_64", "-enable-kvm", "-cpu", "host,topoext=on",
            "-smp", "8,sockets=2,cores=2,threads=2", "-m", "2G",
            "-object", "memory-backend-ram,id=ram0,size=1G",
            "-object", "memory-backend-ram,id=ram1,size=1G",
            "-numa", "node,nodeid=0,cpus=0-3,memdev=ram0",
            "-numa", "node,nodeid=1,cpus=4-7,memdev=ram1",
            "-kernel", str(args.kernel.resolve()), "-initrd", str(image),
            "-append", "console=ttyS0 panic=-1 scx_lavd_test_vm=1",
            "-nographic", "-no-reboot", "-nic", "none",
            "-monitor", f"unix:{args.log}.monitor,server=on,wait=off",
        ]
        print(f"Running disposable guest; output: {args.log}", flush=True)
        with args.log.open("w") as log:
            try:
                subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                               timeout=args.timeout, check=True)
            except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
                print("\n".join(args.log.read_text().splitlines()[-80:]))
                raise
        output = args.log.read_text()
        print("\n".join(output.splitlines()[-35:]))
        if not re.search(r"^SCX_LAVD_VM_RESULT=0\r?$", output, re.MULTILINE):
            raise SystemExit(f"Guest tests failed; see {args.log}")


if __name__ == "__main__":
    main()
