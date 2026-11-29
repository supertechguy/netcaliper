# SPDX-License-Identifier: GPL-3.0-only
"""AirMapper floor plans: decode/normalise untrusted images (EXIF orientation, pixel bombs, junk),
PDF page 1 via pdftoppm, the ≤ 512 KB cloud copy, calibration maths, and the helper's USB import
(removable devices only, read-only mount, no symlinks / traversal). Images are generated here."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest
from PIL import Image

from netcaliper.core import floorplan as fp
from netcaliper.drivers.snapshot import which
from netcaliper.helper.actions import UsbImport
from netcaliper.helper.ops import OpError
from netcaliper.helper.usb import UsbOps, valid_relpath


def _png(w: int, h: int, mode: str = "RGB") -> bytes:
    img = Image.new(mode, (w, h), (255, 255, 255) if mode == "RGB" else 0)
    for x in range(0, w, 7):
        for y in range(0, h, 7):
            img.putpixel((x, y), (x % 256, y % 256, 90) if mode == "RGB" else 128)
    out = io.BytesIO()
    img.save(out, "PNG")
    return out.getvalue()


def _jpeg(w: int, h: int, orientation: int | None = None) -> bytes:
    img = Image.new("RGB", (w, h), (200, 30, 30))
    out = io.BytesIO()
    exif = Image.Exif()
    if orientation:
        exif[0x0112] = orientation
    exif[0x010F] = "SyntheticCam"  # metadata that must not survive
    img.save(out, "JPEG", exif=exif.tobytes())
    return out.getvalue()


async def test_decode_png_and_jpeg() -> None:
    d = await fp.decode(_png(640, 400))
    assert (d.ext, d.w, d.h) == ("png", 640, 400) and fp.sniff(d.data) == "png" and len(d.sha256) == 64
    j = await fp.decode(_jpeg(300, 200, orientation=6))  # rotated 90° in EXIF
    assert (j.ext, j.w, j.h) == ("jpg", 200, 300)
    assert b"SyntheticCam" not in j.data
    big = await fp.decode(_png(5000, 1000))
    assert max(big.w, big.h) == fp.LOCAL_MAX_PX and big.h == 819
    t = await fp.decode(_png(50, 50, "RGBA"))  # transparency flattened onto white
    assert Image.open(io.BytesIO(t.data)).mode == "RGB"


async def test_decode_refuses_junk_and_bombs() -> None:
    for junk in (b"", b"hello", b"GIF89a" + b"\x00" * 20, b"\x89PNG\r\n\x1a\n" + b"\x00" * 40):
        with pytest.raises(fp.PlanError):
            await fp.decode(junk)
    with pytest.raises(fp.PlanError, match="20 MB"):
        await fp.decode(b"\x89PNG" + b"\x00" * (fp.MAX_UPLOAD + 1))
    bomb = Image.new("1", (8000, 6000))  # 48 MP, tiny on disk
    out = io.BytesIO()
    bomb.save(out, "PNG")
    assert len(out.getvalue()) < 200_000
    with pytest.raises(fp.PlanError, match="too large"):
        await fp.decode(out.getvalue())


@pytest.mark.skipif(which("pdftoppm") is None, reason="poppler-utils not installed")
async def test_pdf_page_one() -> None:
    pdf = io.BytesIO()
    Image.new("RGB", (400, 300), (10, 200, 10)).save(pdf, "PDF")
    d = await fp.decode(pdf.getvalue())
    assert d.ext == "png" and max(d.w, d.h) == fp.LOCAL_MAX_PX
    with pytest.raises(fp.PlanError, match="render"):
        await fp.decode(b"%PDF-1.4\nnot really a pdf")


async def test_cloud_copy_fits() -> None:
    noisy = Image.effect_noise((3000, 2200), 90).convert("RGB")  # worst case for JPEG
    out = io.BytesIO()
    noisy.save(out, "PNG")
    c = await fp.cloud_copy(out.getvalue())
    assert fp.sniff(c) == "jpeg" and len(c) <= fp.CLOUD_MAX_BYTES
    w, h = await fp.check_cloud_image(c)
    assert max(w, h) <= fp.CLOUD_MAX_PX
    with pytest.raises(fp.PlanError):
        await fp.check_cloud_image(_png(10, 10))


def test_calibration() -> None:
    assert fp.m_per_px((0, 0), (300, 400), 10.0) == pytest.approx(0.02)
    for bad in (((0, 0), (3, 4), 10.0), ((0, 0), (300, 400), 0.0)):
        with pytest.raises(fp.PlanError):
            fp.m_per_px(*bad)
    assert fp.blank_size(40, 25) == (400, 250)
    with pytest.raises(fp.PlanError):
        fp.blank_size(0.5, 10)


# ---------------------------------------------------------------- helper: USB import


class FakeRunner:
    def __init__(self, fs: str = "vfat") -> None:
        self.calls: list[list[str]] = []
        self.fs = fs

    async def __call__(self, argv: list[str]) -> tuple[int, str, str]:
        self.calls.append(argv)
        if argv[0] == "blkid":
            return (0, self.fs + "\n", "") if self.fs else (2, "", "")
        return 0, "", ""


@pytest.fixture
def usb(tmp_path: Path) -> tuple[UsbOps, FakeRunner, Path]:
    sysfs = tmp_path / "sys"
    (sysfs / "block/sda/sda1").mkdir(parents=True)
    (sysfs / "block/sda/removable").write_text("1\n")
    (sysfs / "block/sdb").mkdir(parents=True)  # a fixed disk: never offered
    (sysfs / "block/sdb/removable").write_text("0\n")
    (sysfs / "block/mmcblk0").mkdir(parents=True)
    stick = tmp_path / "mnt"  # what the "mounted" stick contains
    (stick / "plans/old").mkdir(parents=True)
    (stick / "plans/old/deeper/deepest").mkdir(parents=True)
    (stick / "plans/ground.png").write_bytes(_png(100, 80))
    (stick / "plans/old/first.PDF").write_bytes(b"%PDF-1.4")
    (stick / "plans/old/deeper/deepest/too-deep.png").write_bytes(b"x")
    (stick / "notes.txt").write_text("not a plan")
    (stick / ".hidden").mkdir()
    (stick / ".hidden/secret.png").write_bytes(b"x")
    os.symlink("/etc/passwd", stick / "plans/link.png")
    run = FakeRunner()
    ops = UsbOps(run, sysfs, tmp_path / "dev", stick, tmp_path / "import")
    return ops, run, tmp_path


async def test_usb_list_only_removable_and_plans(usb: tuple[UsbOps, FakeRunner, Path]) -> None:
    ops, run, _ = usb
    assert ops.partitions() == ["sda1"]
    out = await ops.list_files()
    paths = [f["path"] for f in out["devices"][0]["files"]]
    assert out["devices"][0]["dev"] == "sda1"
    assert paths == ["plans/ground.png", "plans/old/first.PDF"]  # no txt, hidden, symlink, too deep
    mount = next(c for c in run.calls if c[0] == "mount")
    assert mount[1:4] == ["-t", "vfat", "-o"] and mount[4] == "ro,nosuid,nodev,noexec"
    assert run.calls[-1][0] == "umount"


async def test_usb_import_copies_safely(usb: tuple[UsbOps, FakeRunner, Path]) -> None:
    ops, run, tmp = usb
    r = await ops.import_file("sda1", "plans/ground.png")
    copied = tmp / "import" / r["file"]
    assert r["file"].endswith(".png") and copied.read_bytes() == (tmp / "mnt/plans/ground.png").read_bytes()
    assert oct(copied.stat().st_mode & 0o777) == "0o600" and run.calls[-1][0] == "umount"
    for dev, path, code in (
        ("sda1", "plans/link.png", "not_found"),  # symlink
        ("sda1", "plans/../notes.txt", "bad_path"),
        ("sda1", "notes.txt", "bad_path"),
        ("sda1", "/etc/passwd.png", "bad_path"),
        ("sda1", "plans/missing.png", "not_found"),
        ("sdb", "plans/ground.png", "not_removable"),
        ("mmcblk0p1", "plans/ground.png", "not_removable"),
    ):
        with pytest.raises(OpError) as e:
            await ops.import_file(dev, path)
        assert e.value.code == code, (dev, path)
    ops.run = FakeRunner(fs="iso9660")
    with pytest.raises(OpError) as e:
        await ops.import_file("sda1", "plans/ground.png")
    assert e.value.code == "unsupported_fs"


def test_usb_action_validation() -> None:
    assert UsbImport(dev="sda1", path="a/b.png").dev == "sda1"
    for bad in ({"dev": "mmcblk0p1", "path": "a.png"}, {"dev": "sda1", "path": ""}, {"dev": "sda1"}):
        with pytest.raises(ValueError):
            UsbImport(**bad)  # type: ignore[arg-type]
    assert valid_relpath("a/b/c/d.jpeg") == ["a", "b", "c", "d.jpeg"]
    for bad_path in ("a/b/c/d/e.png", "a\x00.png", "a\n.png", "./a.png", "a//b.png"):
        with pytest.raises(OpError):
            valid_relpath(bad_path)
