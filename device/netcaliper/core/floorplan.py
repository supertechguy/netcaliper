# SPDX-License-Identifier: GPL-3.0-only
"""AirMapper floor plans: decode an untrusted upload (PNG/JPEG/WebP via Pillow, PDF page 1 via
`pdftoppm`), normalise it (EXIF orientation applied, metadata dropped by re-encoding, longest side
≤ 4096 px) and make the cloud copy (JPEG, longest side ≤ 2048 px, ≤ 512 KB). Scale calibration maths.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import math
import tempfile
import warnings
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, ImageOps

from ..drivers.snapshot import which

MAX_UPLOAD = 20 * 1024 * 1024
MAX_PIXELS = 40_000_000
LOCAL_MAX_PX = 4096
CLOUD_MAX_PX = 2048
CLOUD_MAX_BYTES = 512 * 1024
PDF_TIMEOUT_S = 20.0
PDF_DPI = 150


class PlanError(ValueError):
    pass


@dataclass
class Decoded:
    data: bytes  # re-encoded image
    ext: str  # "png" | "jpg"
    w: int
    h: int
    sha256: str


def sniff(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data.startswith(b"%PDF-"):
        return "pdf"
    return None


async def rasterize_pdf(data: bytes) -> bytes:
    """Page 1 of a PDF → PNG, by poppler's `pdftoppm` in a throwaway directory, with a timeout."""
    exe = which("pdftoppm")
    if exe is None:
        raise PlanError("PDF import needs poppler-utils (pdftoppm)")
    with tempfile.TemporaryDirectory(prefix="ncal-pdf-") as tmp:
        src, out = Path(tmp) / "in.pdf", Path(tmp) / "out"
        await asyncio.to_thread(src.write_bytes, data)
        proc = await asyncio.create_subprocess_exec(
            exe,
            "-f",
            "1",
            "-l",
            "1",
            "-r",
            str(PDF_DPI),
            "-scale-to",
            str(LOCAL_MAX_PX),
            "-singlefile",
            "-png",
            str(src),
            str(out),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            _, err = await asyncio.wait_for(proc.communicate(), PDF_TIMEOUT_S)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
            raise PlanError("PDF took too long to render") from None
        png = out.with_suffix(".png")
        if proc.returncode != 0 or not png.exists():
            raise PlanError(f"could not render the PDF: {err.decode(errors='replace').strip()[:120]}")
        return await asyncio.to_thread(png.read_bytes)


def _open(data: bytes) -> Image.Image:
    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        try:
            img = Image.open(io.BytesIO(data))
            if img.format not in ("PNG", "JPEG", "WEBP"):
                raise PlanError(f"unsupported image type {img.format}")
            if img.width * img.height > MAX_PIXELS:
                raise PlanError(f"image too large ({img.width} x {img.height} px)")
            img.load()
        except (Image.DecompressionBombWarning, Image.DecompressionBombError) as e:
            raise PlanError("image too large") from e
        except PlanError:
            raise
        except Exception as e:  # Pillow raises a zoo of types for broken files
            raise PlanError(f"not a readable image ({type(e).__name__})") from e
    return img


def _normalise(data: bytes, kind: str) -> Decoded:
    img = _open(data)
    img = ImageOps.exif_transpose(img) or img
    if img.mode not in ("RGB", "L"):
        bg = Image.new("RGB", img.size, (255, 255, 255))  # transparent PNGs: plans are drawn on white
        rgba = img.convert("RGBA")
        bg.paste(rgba, mask=rgba.getchannel("A"))
        img = bg
    img.thumbnail((LOCAL_MAX_PX, LOCAL_MAX_PX), Image.Resampling.LANCZOS)
    out = io.BytesIO()
    if kind == "jpeg":  # photos/scans stay JPEG; drawings (PNG/PDF/WebP) become PNG
        img.save(out, "JPEG", quality=90, optimize=True)
        ext = "jpg"
    else:
        img.save(out, "PNG", optimize=True)
        ext = "png"
    b = out.getvalue()
    return Decoded(b, ext, img.width, img.height, hashlib.sha256(b).hexdigest())


async def decode(data: bytes) -> Decoded:
    if len(data) > MAX_UPLOAD:
        raise PlanError("file larger than 20 MB")
    kind = sniff(data)
    if kind is None:
        raise PlanError("not a PNG, JPEG, WebP or PDF file")
    if kind == "pdf":
        data, kind = await rasterize_pdf(data), "png"
    return await asyncio.to_thread(_normalise, data, kind)


def _cloud_copy(data: bytes) -> bytes:
    img = _open(data).convert("RGB")
    img.thumbnail((CLOUD_MAX_PX, CLOUD_MAX_PX), Image.Resampling.LANCZOS)
    while True:
        for q in (85, 75, 65, 55, 45):
            out = io.BytesIO()
            img.save(out, "JPEG", quality=q, optimize=True)
            if out.tell() <= CLOUD_MAX_BYTES:
                return out.getvalue()
        if max(img.size) < 256:
            raise PlanError("cannot fit the plan into 512 KB")
        img = img.resize((int(img.width * 0.8), int(img.height * 0.8)), Image.Resampling.LANCZOS)


async def cloud_copy(data: bytes) -> bytes:
    return await asyncio.to_thread(_cloud_copy, data)


async def check_cloud_image(data: bytes) -> tuple[int, int]:
    """A plan pulled from the cloud is untrusted too: must decode as a JPEG within the limits."""
    if sniff(data) != "jpeg" or len(data) > CLOUD_MAX_BYTES:
        raise PlanError("cloud plan is not a JPEG of at most 512 KB")
    img = await asyncio.to_thread(_open, data)
    return img.width, img.height


def m_per_px(p1: tuple[float, float], p2: tuple[float, float], metres: float) -> float:
    """Scale from two points on the plan (pixels) and the real distance between them."""
    d = math.dist(p1, p2)
    if d < 10 or not 0.1 <= metres <= 10_000:
        raise PlanError("pick two points further apart and a distance between 0.1 m and 10 km")
    return metres / d


BLANK_PX_PER_M = 10


def blank_size(width_m: float, height_m: float) -> tuple[int, int]:
    if not (1 <= width_m <= 400 and 1 <= height_m <= 400):
        raise PlanError("a blank grid is 1-400 m on each side")
    return round(width_m * BLANK_PX_PER_M), round(height_m * BLANK_PX_PER_M)
