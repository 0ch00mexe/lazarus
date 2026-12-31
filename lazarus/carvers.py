"""Strict file carvers, signature scanning, and structural integrity verifiers."""

import hashlib
import io
import os
import struct
import zipfile
import zlib

from .classify import compute_file_fingerprint, extract_exif_year_month, extract_mp4_year_month
from .constants import (
    AUDIO_BRANDS,
    HEIC_BRANDS,
    MAX_AUDIO_SIZE,
    MAX_DOC_SIZE,
    MAX_PHOTO_SIZE,
    MAX_VIDEO_SIZE,
    STREAM_COPY_CHUNK,
    VALID_ISOBMFF_BOXES,
    VIDEO_BRANDS,
)
from .utils import open_new_binary_nofollow

# Uniform return marker when a valid carved file is already present in seen_fingerprints
SKIP_DUPLICATE = "__SKIP_DUP__"

_VALID_JPEG_FIRST_MARKERS = frozenset({
    0xE0, 0xE1, 0xE2, 0xEC, 0xED, 0xEE, 0xDB, 0xC4, 0xFE, 0xC0, 0xC1, 0xC2,
})
_VALID_JPEG_POST_SOS_MARKERS = frozenset({
    0xC4, 0xDB, 0xDD, 0xDA, 0xE0, 0xE1, 0xE2, 0xED, 0xEE, 0xFE,
})


def parse_strict_jpeg_buffer(buf: bytes, start: int, min_bytes: int = 8192, min_dim: int = 64):
    """Zero-copy JPEG marker walker on an in-memory buffer.

    Returns (end_rel_len, payload, exif_ym), 'NEED_MORE', or None.
    Fixes v8.0.7 bugs:
      - 0xFF 0xFF 0xD9 fill bytes before EOI no longer skip the second 0xFF
      - Allows valid APP13/APP14/DHT initial and post-SOS markers
      - Respects MAX_PHOTO_SIZE (80 MB)
    """
    n = len(buf)
    if n - start < 512 or buf[start : start + 2] != b"\xff\xd8":
        return None
    if buf[start + 2] != 0xFF or buf[start + 3] not in _VALID_JPEG_FIRST_MARKERS:
        return None

    pos = start + 2
    max_pos = min(n, start + MAX_PHOTO_SIZE)
    has_sof = False
    has_sos = False

    while pos + 4 <= max_pos:
        if buf[pos] != 0xFF:
            return None
        while pos < max_pos and buf[pos] == 0xFF:
            pos += 1
        if pos >= max_pos:
            return "NEED_MORE" if max_pos == n else None
        marker = buf[pos]
        pos += 1
        if marker == 0xD9:
            return None
        if marker == 0x01 or (0xD0 <= marker <= 0xD7):
            continue
        if pos + 2 > max_pos:
            return "NEED_MORE" if max_pos == n else None
        seg_len = (buf[pos] << 8) | buf[pos + 1]
        if seg_len < 2:
            return None
        if pos + seg_len > max_pos:
            return "NEED_MORE" if max_pos == n else None
        if marker in (0xC0, 0xC1, 0xC2) and seg_len >= 7:
            h = (buf[pos + 3] << 8) | buf[pos + 4]
            w = (buf[pos + 5] << 8) | buf[pos + 6]
            if w < min_dim or h < min_dim or w > 30000 or h > 30000:
                return None
            has_sof = True
        if marker == 0xDA:
            has_sos = True
            pos += seg_len
            break
        pos += seg_len

    if not (has_sof and has_sos):
        return "NEED_MORE" if pos >= n - 4 else None

    while True:
        idx = buf.find(b"\xff", pos, max_pos)
        if idx == -1 or idx + 1 >= max_pos:
            return "NEED_MORE" if max_pos == n else None
        nxt = buf[idx + 1]
        if nxt == 0xFF:
            # Fill byte before marker: advance by 1 so the second 0xFF is inspected!
            pos = idx + 1
            continue
        if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
            pos = idx + 2
            continue
        if nxt == 0xD9:
            end_len = (idx + 2) - start
            if end_len < min_bytes:
                return None
            payload = buf[start : idx + 2]
            return end_len, payload, extract_exif_year_month(payload)
        if nxt in _VALID_JPEG_POST_SOS_MARKERS:
            if idx + 4 > max_pos:
                return "NEED_MORE" if max_pos == n else None
            seg_len = (buf[idx + 2] << 8) | buf[idx + 3]
            if seg_len < 2:
                return None
            if idx + 2 + seg_len > max_pos:
                return "NEED_MORE" if max_pos == n else None
            pos = idx + 2 + seg_len
            continue
        return None


def carve_strict_jpeg(f, abs_offset: int, min_bytes: int = 8192, min_dim: int = 64, mem_buf=None, mem_off: int = 0):
    if mem_buf is not None:
        r = parse_strict_jpeg_buffer(mem_buf, mem_off, min_bytes, min_dim)
        if r is None:
            return None
        if r != "NEED_MORE":
            return abs_offset + r[0], r[1], r[2]

    f.seek(abs_offset)
    buf = f.read(4 * 1024 * 1024)
    r = parse_strict_jpeg_buffer(buf, 0, min_bytes, min_dim)
    if r == "NEED_MORE" and len(buf) == 4 * 1024 * 1024:
        buf += f.read(16 * 1024 * 1024)
        r = parse_strict_jpeg_buffer(buf, 0, min_bytes, min_dim)
    if r is None or r == "NEED_MORE":
        return None
    return abs_offset + r[0], r[1], r[2]


def extract_embedded_jpeg_preview(source, is_jpeg_source: bool = True, max_scan: int = 2 * 1024 * 1024):
    """Extract the largest intact embedded EXIF/RAW JPEG preview without extra copies."""
    try:
        if isinstance(source, (bytes, bytearray, memoryview)):
            buf = bytes(source[:max_scan])
        else:
            with open(source, "rb") as f:
                buf = f.read(max_scan)
    except OSError:
        return None

    best_preview = None
    pos = 3 if (is_jpeg_source and buf.startswith(b"\xff\xd8\xff")) else 0
    attempts = 0
    while pos < len(buf) - 512 and attempts < 24:
        idx = buf.find(b"\xff\xd8\xff", pos)
        if idx == -1:
            break
        attempts += 1
        res = parse_strict_jpeg_buffer(buf, idx, min_bytes=2048, min_dim=48)
        if res and res != "NEED_MORE":
            end_len, payload, _ = res
            if best_preview is None or len(payload) > len(best_preview):
                best_preview = payload
            pos = idx + max(end_len, 3)
        else:
            pos = idx + 3
    return best_preview


def parse_strict_png_buffer(buf: bytes, start: int):
    """Fast in-memory PNG chunk + chained CRC32 walker (no ctype+body allocation)."""
    end_lim = len(buf)
    if end_lim - start < 33 or buf[start : start + 8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos = start + 8
    seen_ihdr = False
    mv = memoryview(buf)
    while pos + 12 <= end_lim and (pos - start) < MAX_PHOTO_SIZE:
        length, ctype = struct.unpack_from(">I4s", buf, pos)
        if length > 32 * 1024 * 1024 or not all(65 <= b <= 90 or 97 <= b <= 122 for b in ctype):
            return None
        if pos + 12 + length > end_lim:
            return "NEED_MORE"
        body_mv = mv[pos + 8 : pos + 8 + length]
        crc_exp = struct.unpack_from(">I", buf, pos + 8 + length)[0]
        crc_calc = zlib.crc32(body_mv, zlib.crc32(ctype)) & 0xFFFFFFFF
        if crc_calc != crc_exp:
            return None
        if not seen_ihdr:
            if ctype != b"IHDR" or length != 13:
                return None
            w, h = struct.unpack_from(">II", buf, pos + 8)
            if w < 32 or h < 32 or w > 30000 or h > 30000:
                return None
            seen_ihdr = True
        pos += 12 + length
        if ctype == b"IEND":
            total = pos - start
            return (total, buf[start:pos]) if total >= 512 else None
    return "NEED_MORE" if (pos - start) < MAX_PHOTO_SIZE and pos + 12 > end_lim else None


def carve_strict_png(f, abs_offset: int, mem_buf=None, mem_off: int = 0):
    """Single unified PNG carver using parse_strict_png_buffer first."""
    if mem_buf is not None:
        r = parse_strict_png_buffer(mem_buf, mem_off)
        if r is None:
            return None
        if r != "NEED_MORE":
            return abs_offset + r[0], r[1]

    f.seek(abs_offset)
    buf = f.read(4 * 1024 * 1024)
    r = parse_strict_png_buffer(buf, 0)
    if r == "NEED_MORE" and len(buf) == 4 * 1024 * 1024:
        buf += f.read(MAX_PHOTO_SIZE - len(buf))
        r = parse_strict_png_buffer(buf, 0)
    if r is None or r == "NEED_MORE":
        return None
    return abs_offset + r[0], r[1]


def detect_office_zip_ext(payload: bytes) -> str:
    """Distinguish DOCX / XLSX / PPTX / ODT from generic ZIP."""
    try:
        with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
            names = zf.namelist()
            if not names:
                return ""
            joined = "\n".join(names[:64])
            if "word/" in joined:
                return "docx"
            if "xl/" in joined:
                return "xlsx"
            if "ppt/" in joined:
                return "pptx"
            if "content.xml" in joined and "mimetype" in joined:
                return "odt"
            return "zip"
    except Exception:
        return ""


def _read_header_fast(f, abs_offset: int, size: int, mem_buf=None, mem_off: int = 0) -> bytes:
    if mem_buf is not None and mem_off >= 0 and mem_off + size <= len(mem_buf):
        return mem_buf[mem_off : mem_off + size]
    try:
        f.seek(abs_offset)
        return f.read(size)
    except OSError:
        return b""


def _stream_carve_to_disk(f, abs_offset: int, total_size: int, dest_path: str, stop_flag) -> bool:
    f.seek(abs_offset)
    remaining = total_size
    try:
        with open_new_binary_nofollow(dest_path) as wf:
            while remaining > 0 and not stop_flag.is_set():
                chunk = f.read(min(STREAM_COPY_CHUNK, remaining))
                if not chunk:
                    break
                wf.write(chunk)
                remaining -= len(chunk)
        if remaining > 0:
            try:
                os.remove(dest_path)
            except OSError:
                pass
            return False
        return True
    except OSError:
        try:
            if os.path.exists(dest_path):
                os.remove(dest_path)
        except OSError:
            pass
        return False


def carve_isobmff_64gb(
    f,
    abs_offset: int,
    out_path_fn,
    stop_flag,
    check_free_space,
    seen_fingerprints: set,
    want_cats: set = None,
    mem_buf=None,
    mem_off: int = 0,
):
    """Stream & validate MP4 / MOV / M4V / 3GP / M4A / HEIC up to 64 GB.

    Returns uniform (dest_path_or_SKIP, cat, ext_upper, total_size) or None.
    """
    first = _read_header_fast(f, abs_offset, 32, mem_buf, mem_off)
    if len(first) < 16 or first[4:8] != b"ftyp":
        return None
    ftyp_size = struct.unpack(">I", first[0:4])[0]
    if ftyp_size < 16 or ftyp_size > 256:
        return None

    brand = first[8:12]
    is_heic = brand in HEIC_BRANDS
    is_audio = brand in AUDIO_BRANDS
    is_video = brand in VIDEO_BRANDS
    if not (is_heic or is_audio or is_video):
        ftyp_raw = _read_header_fast(f, abs_offset, ftyp_size, mem_buf, mem_off)
        compat = [ftyp_raw[i : i + 4] for i in range(16, len(ftyp_raw) - 3, 4)]
        if any(b in HEIC_BRANDS for b in compat):
            is_heic = True
        elif any(b in AUDIO_BRANDS for b in compat):
            is_audio = True
        elif any(b in VIDEO_BRANDS for b in compat):
            is_video = True
        else:
            return None

    cat = "Фото" if is_heic else ("Аудио" if is_audio else "Видео")
    if want_cats is not None and cat not in want_cats:
        return None

    if is_heic:
        ext = "avif" if brand == b"avif" else "heic"
    elif is_audio:
        ext = "m4a"
    elif brand == b"qt  ":
        ext = "mov"
    elif brand.startswith(b"3gp") or brand == b"3g2a":
        ext = "3gp"
    else:
        ext = "mp4"

    max_allowed = MAX_PHOTO_SIZE if is_heic else (MAX_AUDIO_SIZE if is_audio else MAX_VIDEO_SIZE)
    cur = abs_offset
    seen_boxes = set()
    date_folder = ""
    box_count = 0
    mem_base = abs_offset - mem_off if mem_buf is not None else -1

    while cur - abs_offset < max_allowed and box_count < 8192:
        if stop_flag.is_set():
            return None
        rel_mem = cur - mem_base if mem_buf is not None else -1
        if mem_buf is not None and 0 <= rel_mem and rel_mem + 16 <= len(mem_buf):
            hdr = mem_buf[rel_mem : rel_mem + 16]
        else:
            try:
                f.seek(cur)
                hdr = f.read(16)
            except OSError:
                break
        if len(hdr) < 8:
            break
        size32, btype = struct.unpack(">I4s", hdr[:8])
        if btype not in VALID_ISOBMFF_BOXES:
            break
        if size32 == 1:
            if len(hdr) < 16:
                break
            box_size = struct.unpack(">Q", hdr[8:16])[0]
            if box_size < 16:
                break
        elif size32 == 0:
            break
        else:
            box_size = size32
            if box_size < 8:
                break
        if (cur - abs_offset) + box_size > max_allowed:
            break
        seen_boxes.add(btype)
        if btype == b"moov" and not date_folder and box_size <= 16 * 1024 * 1024:
            probe_len = min(box_size, 512 * 1024)
            if mem_buf is not None and 0 <= rel_mem and rel_mem + probe_len <= len(mem_buf):
                moov_head = mem_buf[rel_mem : rel_mem + probe_len]
            else:
                try:
                    f.seek(cur)
                    moov_head = f.read(probe_len)
                except OSError:
                    moov_head = b""
            date_folder = extract_mp4_year_month(moov_head)
        cur += box_size
        box_count += 1

    total_size = cur - abs_offset
    if is_heic:
        if b"meta" not in seen_boxes or total_size < 4096:
            return None
    else:
        if b"mdat" not in seen_boxes or (b"moov" not in seen_boxes and b"moof" not in seen_boxes):
            return None
        if total_size < 16384:
            return None

    fp_head = _read_header_fast(f, abs_offset, min(65536, total_size), mem_buf, mem_off)
    fp = compute_file_fingerprint(fp_head, total_size)
    if fp in seen_fingerprints:
        return SKIP_DUPLICATE, cat, ext.upper(), total_size

    # Skip oversized file cleanly instead of aborting the whole scan!
    if not check_free_space(total_size):
        return None

    dest_path = out_path_fn(cat, date_folder, ext, "", first)
    if not _stream_carve_to_disk(f, abs_offset, total_size, dest_path, stop_flag):
        return None

    seen_fingerprints.add(fp)
    return dest_path, cat, ext.upper(), total_size


def carve_riff_media(
    f,
    abs_offset: int,
    out_path_fn,
    stop_flag,
    check_free_space,
    seen_fingerprints: set,
    want_cats: set = None,
    mem_buf=None,
    mem_off: int = 0,
):
    """Carve AVI video, WAV audio, and WebP images with strict subchunk validation.

    Returns uniform (dest_path_or_SKIP, cat, ext_upper, total_size) or None.
    """
    hdr = _read_header_fast(f, abs_offset, 32, mem_buf, mem_off)
    if len(hdr) < 16 or hdr[0:4] != b"RIFF":
        return None
    riff_size = struct.unpack("<I", hdr[4:8])[0]
    kind = hdr[8:12]
    if kind not in (b"AVI ", b"WAVE", b"WEBP"):
        return None
    total_size = riff_size + 8
    if kind == b"AVI ":
        if hdr[12:16] != b"LIST" or total_size < 8192 or total_size > MAX_VIDEO_SIZE:
            return None
        ext, cat = "avi", "Видео"
    elif kind == b"WAVE":
        if hdr[12:16] not in (b"fmt ", b"JUNK", b"LIST", b"bext") or total_size < 4096 or total_size > MAX_AUDIO_SIZE:
            return None
        ext, cat = "wav", "Аудио"
    else:
        if hdr[12:16] not in (b"VP8 ", b"VP8L", b"VP8X") or total_size < 1024 or total_size > MAX_PHOTO_SIZE:
            return None
        ext, cat = "webp", "Фото"

    if want_cats is not None and cat not in want_cats:
        return None

    fp_head = _read_header_fast(f, abs_offset, min(65536, total_size), mem_buf, mem_off)
    fp = compute_file_fingerprint(fp_head, total_size)
    if fp in seen_fingerprints:
        return SKIP_DUPLICATE, cat, ext.upper(), total_size

    if not check_free_space(total_size):
        return None

    dest_path = out_path_fn(cat, "", ext, "", hdr)
    if not _stream_carve_to_disk(f, abs_offset, total_size, dest_path, stop_flag):
        return None

    seen_fingerprints.add(fp)
    return dest_path, cat, ext.upper(), total_size


def _read_ebml_vint(data: bytes, pos: int):
    if pos >= len(data):
        return None, 0
    first = data[pos]
    if first == 0:
        return None, 0
    length = 1
    mask = 0x80
    while (first & mask) == 0 and length < 8:
        mask >>= 1
        length += 1
    if pos + length > len(data):
        return None, 0
    val = first & (mask - 1)
    for i in range(1, length):
        val = (val << 8) | data[pos + i]
    return val, length


def carve_ebml_mkv_webm(
    f,
    abs_offset: int,
    out_path_fn,
    stop_flag,
    check_free_space,
    seen_fingerprints: set,
    mem_buf=None,
    mem_off: int = 0,
):
    """Carve MKV / WebM video containers via EBML Header + Segment VINT size.

    Returns uniform (dest_path_or_SKIP, cat, ext_upper, total_size) or None.
    """
    hdr = _read_header_fast(f, abs_offset, 256, mem_buf, mem_off)
    if len(hdr) < 32 or hdr[0:4] != b"\x1a\x45\xdf\xa3":
        return None
    ebml_size, vint_len = _read_ebml_vint(hdr, 4)
    if not ebml_size or ebml_size > 160:
        return None
    ebml_end = 4 + vint_len + ebml_size
    if ebml_end + 12 > len(hdr):
        return None
    ebml_body = hdr[4 + vint_len : ebml_end]
    if b"webm" in ebml_body:
        ext = "webm"
    elif b"matroska" in ebml_body:
        ext = "mkv"
    else:
        return None

    # Segment element ID: 0x18 0x53 0x80 0x67
    if hdr[ebml_end : ebml_end + 4] != b"\x18\x53\x80\x67":
        return None
    seg_size, seg_vlen = _read_ebml_vint(hdr, ebml_end + 4)
    if not seg_size or seg_size < 8192 or seg_size > MAX_VIDEO_SIZE:
        return None
    total_size = ebml_end + 4 + seg_vlen + seg_size
    if total_size > MAX_VIDEO_SIZE:
        return None

    fp_head = _read_header_fast(f, abs_offset, min(65536, total_size), mem_buf, mem_off)
    fp = compute_file_fingerprint(fp_head, total_size)
    if fp in seen_fingerprints:
        return SKIP_DUPLICATE, "Видео", ext.upper(), total_size

    if not check_free_space(total_size):
        return None

    dest_path = out_path_fn("Видео", "", ext, "", hdr[:64])
    if not _stream_carve_to_disk(f, abs_offset, total_size, dest_path, stop_flag):
        return None

    seen_fingerprints.add(fp)
    return dest_path, "Видео", ext.upper(), total_size


def verify_header_matches_ext(head: bytes, ext: str) -> bool:
    """Reject NTFS records whose clusters were already overwritten by other data."""
    if len(head) < 12:
        return False
    if ext in (".jpg", ".jpeg"):
        return head.startswith(b"\xff\xd8\xff")
    if ext == ".png":
        return head.startswith(b"\x89PNG\r\n\x1a\n")
    if ext == ".gif":
        return head.startswith((b"GIF87a", b"GIF89a"))
    if ext == ".bmp":
        return head.startswith(b"BM")
    if ext in (".nef", ".cr2", ".dng", ".arw", ".tif", ".tiff"):
        return head.startswith((b"II\x2a\x00", b"MM\x00\x2a"))
    if ext == ".webp":
        return head[0:4] == b"RIFF" and head[8:12] == b"WEBP"
    if ext in (".mp4", ".mov", ".m4v", ".3gp", ".heic", ".heif", ".m4a"):
        return head[4:8] in (b"ftyp", b"moov", b"mdat", b"wide", b"free")
    if ext == ".avi":
        return head[0:4] == b"RIFF" and head[8:12] == b"AVI "
    if ext in (".mkv", ".webm"):
        return head.startswith(b"\x1a\x45\xdf\xa3")
    if ext in (".mts", ".m2ts"):
        return head[0] == 0x47 or (len(head) >= 5 and head[4] == 0x47)
    if ext == ".pdf":
        return head.startswith(b"%PDF-")
    if ext in (".zip", ".docx", ".xlsx", ".pptx", ".odt"):
        return head.startswith(b"PK\x03\x04")
    if ext in (".doc", ".xls", ".ppt"):
        return head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
    if ext == ".rtf":
        return head.startswith(b"{\\rtf")
    if ext == ".7z":
        return head.startswith(b"7z\xbc\xaf\x27\x1c")
    if ext == ".rar":
        return head.startswith(b"Rar!\x1a\x07")
    if ext == ".gz":
        return head.startswith(b"\x1f\x8b")
    if ext == ".wav":
        return head[0:4] == b"RIFF" and head[8:12] == b"WAVE"
    if ext == ".flac":
        return head.startswith(b"fLaC")
    if ext == ".ogg":
        return head.startswith(b"OggS")
    if ext == ".mp3":
        return head.startswith(b"ID3") or (head[0] == 0xFF and (head[1] & 0xE0) == 0xE0)
    return True


def verify_full_mft_file_integrity(path: str, ext: str) -> bool:
    """Deep structural validation after NTFS MFT extraction."""
    try:
        fsize = os.path.getsize(path)
        if fsize < 512:
            return False

        if ext in (".jpg", ".jpeg"):
            if fsize > MAX_PHOTO_SIZE:
                return True
            with open(path, "rb") as jf:
                res = carve_strict_jpeg(jf, 0, min_bytes=512)
            if not res:
                return False
            return res[0] >= int(fsize * 0.85)

        if ext == ".png":
            if fsize > MAX_PHOTO_SIZE:
                return True
            with open(path, "rb") as pf:
                return carve_strict_png(pf, 0) is not None

        if ext in (".nef", ".cr2", ".dng", ".arw"):
            with open(path, "rb") as rf:
                hdr = rf.read(16)
                if len(hdr) < 8:
                    return False
                if hdr[:4] == b"II\x2a\x00":
                    endian = "<"
                elif hdr[:4] == b"MM\x00\x2a":
                    endian = ">"
                else:
                    return False
                ifd_off = struct.unpack(endian + "I", hdr[4:8])[0]
                if ifd_off < 8 or ifd_off + 2 > fsize:
                    return False
                rf.seek(ifd_off)
                ec_raw = rf.read(2)
                if len(ec_raw) < 2:
                    return False
                entry_count = struct.unpack(endian + "H", ec_raw)[0]
                if entry_count < 3 or entry_count > 256:
                    return False
                rf.seek(max(0, fsize - 4096))
                tail = rf.read(4096)
                if len(set(tail)) <= 2:
                    return False
            return True

        if ext == ".pdf":
            with open(path, "rb") as pf:
                pf.seek(max(0, fsize - 4096))
                tail = pf.read(4096)
            return b"%%EOF" in tail

        if ext in (".zip", ".docx", ".xlsx", ".pptx", ".odt"):
            if fsize <= MAX_DOC_SIZE:
                with zipfile.ZipFile(path, "r") as zf:
                    return len(zf.namelist()) > 0
            return True

        if ext in (".mp4", ".mov", ".m4v", ".3gp", ".m4a"):
            with open(path, "rb") as vf:
                cur = 0
                seen = set()
                boxes = 0
                while cur + 8 <= fsize and boxes < 2048:
                    vf.seek(cur)
                    hdr = vf.read(16)
                    if len(hdr) < 8:
                        break
                    s32, bt = struct.unpack(">I4s", hdr[:8])
                    if bt not in VALID_ISOBMFF_BOXES:
                        break
                    if s32 == 0:
                        seen.add(bt)
                        break
                    bs = struct.unpack(">Q", hdr[8:16])[0] if (s32 == 1 and len(hdr) >= 16) else s32
                    if bs < 8 or cur + bs > fsize + 65536:
                        break
                    seen.add(bt)
                    cur += bs
                    boxes += 1
                return (b"mdat" in seen) and (b"moov" in seen or b"moof" in seen)
    except Exception:
        return False
    return True


def find_earliest_signature(chunk: bytes, pos: int, want_cats: set):
    """Find the EARLIEST candidate magic header offset in `chunk[pos:]`.

    Uses C-speed `bytes.find()` for each active signature and picks the minimum offset,
    fixing the v8.0.7 bug where fixed-priority search skipped earlier files in the chunk
    and eliminating slow 8-branch regex alternation.
    """
    best_idx = -1
    best_kind = ""

    def _check(sig: bytes, kind: str, start_off: int = pos, adjust: int = 0):
        nonlocal best_idx, best_kind
        # Bound search end to best_idx so later searches stop early!
        end = (best_idx - adjust) if best_idx != -1 else len(chunk)
        if start_off >= end:
            return
        idx = chunk.find(sig, start_off, end)
        if idx != -1:
            real_idx = idx + adjust
            if real_idx >= pos and (best_idx == -1 or real_idx < best_idx):
                best_idx = real_idx
                best_kind = kind

    if "Фото" in want_cats:
        _check(b"\xff\xd8\xff", "jpg")
        _check(b"\x89PNG\r\n\x1a\n", "png")
    if "Видео" in want_cats or "Фото" in want_cats or "Аудио" in want_cats:
        _check(b"ftyp", "ftyp", start_off=pos + 4, adjust=-4)
        _check(b"RIFF", "riff")
    if "Видео" in want_cats:
        _check(b"\x1a\x45\xdf\xa3", "mkv")
    if "Документы" in want_cats:
        _check(b"%PDF-", "pdf")
    if "Документы" in want_cats or "Архивы" in want_cats:
        _check(b"PK\x03\x04", "zip")
    if "Архивы" in want_cats:
        _check(b"7z\xbc\xaf\x27\x1c", "7z")

    return best_idx, best_kind
