# SPDX-License-Identifier: GPL-3.0-only
"""USB stick import for AirMapper floor plans (helper actions `usb.list` / `usb.import`).

The only file access the helper offers, and deliberately narrow:
* devices: block devices the kernel reports as removable or on a USB bus (`sd*` only), partitions
  of those, filesystems vfat / exfat / ext4 / ntfs only;
* mounted read-only, `nosuid,nodev,noexec`, on the helper's own mount point (its private mount
  namespace), and unmounted again before the call returns;
* listing: regular files with an image/PDF extension, ≤ 3 directories deep, ≤ 200 entries, no
  symlinks followed, names that are plain printable UTF-8;
* import: the path is re-walked component by component with `openat(O_NOFOLLOW)` (no symlink, no
  `..`), the file must be regular and ≤ 20 MB, and it is copied into `/run/netcaliper/import/` as a
  new file owned by the service user (0600). Core decodes it as an untrusted upload and deletes it.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import stat
import uuid
from pathlib import Path
from typing import Any

from .ops import OpError, Runner, run_exec

DEV_RE = re.compile(r"^sd[a-z]{1,2}[0-9]{0,2}$")
COMPONENT_RE = re.compile(r"^[^/\x00-\x1f\x7f]{1,128}$")
EXTS = (".png", ".jpg", ".jpeg", ".webp", ".pdf")
FS = {"vfat": "vfat", "exfat": "exfat", "ext4": "ext4", "ntfs": "ntfs3"}
MAX_FILE = 20 * 1024 * 1024
MAX_LIST = 200
MAX_DEPTH = 3
CHUNK = 1 << 20


def valid_relpath(rel: str) -> list[str]:
    parts = rel.split("/")
    if not 1 <= len(parts) <= MAX_DEPTH + 1:
        raise OpError("bad_path", "path too deep")
    for p in parts:
        if not COMPONENT_RE.match(p) or p in (".", ".."):
            raise OpError("bad_path", "invalid path component")
    if not parts[-1].lower().endswith(EXTS):
        raise OpError("bad_path", "not an image or PDF")
    return parts


class UsbOps:
    def __init__(
        self,
        runner: Runner = run_exec,
        sysfs: Path = Path("/sys"),
        dev_dir: Path = Path("/dev"),
        mnt: Path = Path("/run/netcaliper/usb-mnt"),
        import_dir: Path = Path("/run/netcaliper/import"),
        owner: tuple[int, int] | None = None,
    ) -> None:
        self.run = runner
        self.sysfs = sysfs
        self.dev_dir = dev_dir
        self.mnt = mnt
        self.import_dir = import_dir
        self.owner = owner
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------ devices

    def _removable_disks(self) -> list[str]:
        out = []
        block = self.sysfs / "block"
        for d in sorted(block.glob("sd*")) if block.exists() else []:
            if not DEV_RE.match(d.name):
                continue
            removable = (d / "removable").read_text().strip() == "1" if (d / "removable").exists() else False
            on_usb = "/usb" in str(d.resolve())
            if removable or on_usb:
                out.append(d.name)
        return out

    def partitions(self) -> list[str]:
        parts = []
        for disk in self._removable_disks():
            sub = sorted(
                p.name for p in (self.sysfs / "block" / disk).glob(f"{disk}*") if DEV_RE.match(p.name)
            )
            parts += sub or [disk]
        return parts

    async def _fstype(self, dev: str) -> str:
        rc, out, _ = await self.run(["blkid", "-o", "value", "-s", "TYPE", str(self.dev_dir / dev)])
        fs = out.strip()
        if rc != 0 or fs not in FS:
            raise OpError("unsupported_fs", f"{dev}: {fs or 'no filesystem'}")
        return fs

    async def _mount(self, dev: str) -> None:
        if dev not in self.partitions():
            raise OpError("not_removable", dev)
        fs = await self._fstype(dev)
        self.mnt.mkdir(mode=0o700, parents=True, exist_ok=True)
        opts = "ro,nosuid,nodev,noexec" + (",noload" if fs == "ext4" else "")
        rc, _, err = await self.run(
            ["mount", "-t", FS[fs], "-o", opts, str(self.dev_dir / dev), str(self.mnt)]
        )
        if rc != 0:
            raise OpError("mount_failed", err.strip()[:200] or dev)

    async def _umount(self) -> None:
        await self.run(["umount", str(self.mnt)])

    # ------------------------------------------------------------ actions

    async def list_files(self) -> dict[str, Any]:
        async with self._lock:
            devices = []
            for dev in self.partitions():
                entry: dict[str, Any] = {"dev": dev, "files": []}
                try:
                    await self._mount(dev)
                except OpError as e:
                    entry["error"] = e.code
                    devices.append(entry)
                    continue
                try:
                    entry["files"] = await asyncio.to_thread(self._walk)
                finally:
                    await self._umount()
                devices.append(entry)
            return {"devices": devices}

    def _walk(self) -> list[dict[str, Any]]:
        files: list[dict[str, Any]] = []
        root = str(self.mnt)
        for here, dirs, names in os.walk(root, followlinks=False):
            rel_dir = os.path.relpath(here, root)
            depth = 0 if rel_dir == "." else rel_dir.count("/") + 1
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and depth < MAX_DEPTH)
            for n in sorted(names):
                rel = n if rel_dir == "." else f"{rel_dir}/{n}"
                try:
                    valid_relpath(rel)
                    st = os.lstat(os.path.join(here, n))
                except (OpError, OSError):
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE:
                    files.append({"path": rel, "size": st.st_size})
                if len(files) >= MAX_LIST:
                    return files
        return files

    async def import_file(self, dev: str, relpath: str) -> dict[str, Any]:
        parts = valid_relpath(relpath)
        if not DEV_RE.match(dev):
            raise OpError("not_removable", "bad device name")
        async with self._lock:
            await self._mount(dev)
            try:
                return await asyncio.to_thread(self._copy, parts)
            finally:
                await self._umount()

    def _copy(self, parts: list[str]) -> dict[str, Any]:
        fds: list[int] = []
        try:
            fd = os.open(self.mnt, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            fds.append(fd)
            for p in parts[:-1]:
                fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                fds.append(fd)
            src = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            fds.append(src)
        except OSError as e:
            for f in fds:
                os.close(f)
            raise OpError("not_found", "no such file (or a symlink)") from e
        try:
            st = os.fstat(src)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE:
                raise OpError("bad_file", "not a regular file of at most 20 MB")
            self.import_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            if self.owner:
                os.chown(self.import_dir, *self.owner)
            ext = os.path.splitext(parts[-1])[1].lower()
            name = f"{uuid.uuid4().hex}{ext}"
            dst = os.open(self.import_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            copied = 0
            try:
                while chunk := os.read(src, CHUNK):
                    copied += len(chunk)
                    if copied > MAX_FILE:
                        raise OpError("bad_file", "file grew past 20 MB")
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(dst, view) :]
                if self.owner:
                    os.fchown(dst, *self.owner)
            except BaseException:
                os.close(dst)
                with contextlib.suppress(OSError):
                    os.unlink(self.import_dir / name)
                raise
            os.close(dst)
            return {"file": name, "size": copied}
        finally:
            for f in fds:
                os.close(f)
