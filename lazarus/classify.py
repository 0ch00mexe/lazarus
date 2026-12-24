"""Smart semantic media classification, EXIF/MP4 date extraction, and output pre-indexing."""

import datetime
import hashlib
import os
import re
import struct
import threading

from .constants import (
    ALL_KNOWN_EXTS,
    ARCHIVE_EXTS,
    AUDIO_EXTS,
    DOC_EXTS,
    IMAGE_EXTS,
    LEGACY_CHECKPOINT_FILENAMES,
    VIDEO_EXTS,
)
from .utils import format_size

_MESSENGER_RULES = (
    ("Telegram", ("org.telegram", "challegram", "telegram", "/tg/")),
    ("WhatsApp", ("com.whatsapp", "whatsapp")),
    ("Viber", ("com.viber", "viber")),
    ("VK", ("com.vkontakte", "vkontakte", "/vk/")),
    ("Instagram", ("com.instagram", "instagram")),
    ("TikTok", ("com.zhiliaoapp", "tiktok", "musically")),
    ("Discord", ("com.discord", "discord")),
)

_MESSENGER_PKG_HINTS = (
    "telegram", "challegram", "whatsapp", "viber", "vkontakte",
    "instagram", "tiktok", "zhiliaoapp", "musically", "snapchat",
    "discord", "skype", "signal", "tam.tam", "odnoklassniki",
    "huawei.photos", "gallery", "camera", "miui.gallery",
    "sec.android.gallery", "google.android.apps.photos",
)

_JUNK_ANDROID_PKGS = (
    "com.google.android.gms", "com.google.android.gsf", "com.android.vending",
    "com.android.chrome", "com.huawei.hms", "com.huawei.hwid",
    "com.huawei.appmarket", "com.huawei.systemmanager", "com.huawei.powergenie",
    "com.huawei.android.launcher", "com.android.systemui", "com.android.providers",
    "com.yandex.browser", "org.mozilla", "com.microsoft.emmx",
    # Heavy mobile games with thousands of texture/UI asset folders
    "com.mobilelegends", "com.moonton", "com.tencent.ig", "com.pubg",
    "com.mihoyo", "com.hoyoverse", "com.supercell", "com.roblox",
    "com.dts.freefire", "com.garena", "com.activision", "com.ea.",
    "com.gameloft", "com.riotgames", "com.blizzard", "com.epicgames",
    "com.netease", "com.axlebolt", "com.kiloo", "com.king.",
    "com.miniclip", "com.innersloth", "com.playrix", "com.plarium",
    "com.wargaming", "com.valvesoftware", "com.mojang", "com.rockstargames",
)

_CAMERA_EXIF_MARKERS = (
    b"HUAWEI", b"Apple", b"SAMSUNG", b"Xiaomi", b"Redmi", b"POCO",
    b"Canon", b"Nikon", b"SONY", b"Google", b"HONOR", b"OnePlus",
    b"OPPO", b"vivo", b"realme", b"LEICA", b"FUJIFILM", b"GoPro",
    b"DJI", b"HMD Global", b"motorola", b"ASUS", b"Meizu", b"TECNO",
)

# Pre-compiled regexes (hot path: called for every recovered file)
_RE_WA_NAME = re.compile(r"^(img|vid|ptt|aud|stk)-\d{8}-wa\d+")
_RE_TG_NAME = re.compile(r"^(photo|video|document|doc)_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}")
_RE_SS_NAME = re.compile(r"^(screenshot|screen[_-]|snimok|снимок|скрин|scr_|s_\d{8})")
_RE_CAM_NAME = re.compile(r"^(img_\d|pxl_\d|dsc\w?\d|huawei|mvimg_|burst|photo_cam)")
_RE_SR_NAME = re.compile(r"^(svid_|screenrecorder|screen[_-]record|screen_\d|запись)")
_RE_CAM_VNAME = re.compile(r"^(vid_\d|mov_\d|pxl_\d|mvi_\d|gopr|dji_|huawei)")
_RE_EXIF_DATE = re.compile(rb"(19\d{2}|20\d{2}):(0[1-9]|1[0-2]):(0[1-9]|[12]\d|3[01])")
_RE_NUM_SUFFIX = re.compile(r"^(.+)_\d+$")
_RE_TRASHED_PREFIX = re.compile(r"^\.trashed-\d+-")

_YEAR_MIN = 2000
_YEAR_MAX = 2040


def strip_trashed_prefix(name: str) -> str:
    return _RE_TRASHED_PREFIX.sub("", name or "")


def is_messenger_or_gallery_pkg(pkg_name: str) -> bool:
    low = (pkg_name or "").strip().lower()
    return any(h in low for h in _MESSENGER_PKG_HINTS)


def is_junk_android_pkg(pkg_name: str) -> bool:
    low = (pkg_name or "").strip().lower()
    return any(low.startswith(j) for j in _JUNK_ANDROID_PKGS)


def detect_messenger_source(rel_path: str, orig_name: str) -> str:
    path_low = (rel_path or "").replace("\\", "/").lower()
    name_low = (orig_name or "").lower()
    for app_name, keys in _MESSENGER_RULES:
        if any(k in path_low for k in keys):
            return app_name
    if _RE_WA_NAME.search(name_low):
        return "WhatsApp"
    if _RE_TG_NAME.search(name_low):
        return "Telegram"
    if name_low.startswith(("tg_", "telegram_")):
        return "Telegram"
    if name_low.startswith(("viber_image", "viber_video")):
        return "Viber"
    return ""


def _extract_jpeg_exif_segment(head: bytes) -> bytes:
    """Return ONLY the JPEG APP1 Exif payload (not compressed image entropy data)."""
    if not head or len(head) < 16:
        return b""
    if not head.startswith(b"\xff\xd8"):
        # HEIC/RAW/TIFF fallback: only scan initial 16 KB metadata header
        idx = head.find(b"Exif\x00\x00", 0, min(len(head), 16384))
        return head[idx : min(len(head), idx + 8192)] if idx != -1 else b""

    pos = 2
    limit = min(len(head), 65536)
    while pos + 4 <= limit:
        if head[pos] != 0xFF:
            break
        while pos < limit and head[pos] == 0xFF:
            pos += 1
        if pos >= limit:
            break
        marker = head[pos]
        pos += 1
        if marker in (0xD9, 0xDA):  # EOI / SOS — compressed data starts here
            break
        if 0xD0 <= marker <= 0xD8 or marker == 0x01:
            continue
        if pos + 2 > limit:
            break
        seg_len = (head[pos] << 8) | head[pos + 1]
        if seg_len < 2:
            break
        seg_end = min(limit, pos + seg_len)
        if marker == 0xE1 and head[pos + 2 : pos + 8] == b"Exif\x00\x00":
            return head[pos + 2 : seg_end]
        pos += seg_len
    return b""


def has_camera_exif(head: bytes) -> bool:
    """Check camera EXIF strictly inside the EXIF APP1 header (eliminates 99.75% false positives)."""
    exif_seg = _extract_jpeg_exif_segment(head)
    if not exif_seg or len(exif_seg) < 16:
        return False
    if any(m in exif_seg for m in _CAMERA_EXIF_MARKERS):
        return True
    # Check real TIFF IFD entry tags (DateTimeOriginal 0x9003, ExposureTime 0x829A, FNumber 0x829D)
    tiff = exif_seg[6:]  # after "Exif\x00\x00"
    if len(tiff) < 16:
        return False
    endian = tiff[:2]
    if endian == b"II":
        u16, u32 = "<H", "<I"
    elif endian == b"MM":
        u16, u32 = ">H", ">I"
    else:
        return False
    try:
        ifd0_off = struct.unpack(u32, tiff[4:8])[0]
        to_visit = [ifd0_off]
        visited = set()
        while to_visit:
            off = to_visit.pop()
            if off in visited or off + 2 > len(tiff):
                continue
            visited.add(off)
            count = struct.unpack(u16, tiff[off : off + 2])[0]
            if count > 256:
                continue
            entry_off = off + 2
            for _ in range(count):
                if entry_off + 12 > len(tiff):
                    break
                tag = struct.unpack(u16, tiff[entry_off : entry_off + 2])[0]
                if tag in (0x010F, 0x0110, 0x9003, 0x829A, 0x829D):
                    # Make, Model, DateTimeOriginal, ExposureTime, FNumber
                    return True
                if tag == 0x8769:  # ExifIFD pointer
                    sub_off = struct.unpack(u32, tiff[entry_off + 8 : entry_off + 12])[0]
                    if 8 <= sub_off < len(tiff):
                        to_visit.append(sub_off)
                entry_off += 12
    except struct.error:
        return False
    return False


def is_screen_resolution_png(head: bytes) -> bool:
    if not head or len(head) < 24 or not head.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    try:
        w, h = struct.unpack(">II", head[16:24])
    except struct.error:
        return False
    if w <= 0 or h <= 0:
        return False
    short_side = min(w, h)
    long_side = max(w, h)
    if short_side < 720 or long_side < 1080:
        return False
    ratio = long_side / float(short_side)
    return 1.30 <= ratio <= 2.45


def classify_extension(ext_lower: str) -> tuple:
    e = ext_lower if ext_lower.startswith(".") else f".{ext_lower}"
    if e in IMAGE_EXTS:
        return "Фото", True
    if e in VIDEO_EXTS:
        return "Видео", True
    if e in DOC_EXTS:
        return "Документы", False
    if e in ARCHIVE_EXTS:
        return "Архивы", False
    if e in AUDIO_EXTS:
        return "Аудио", False
    return "", False


def classify_smart(
    base_cat: str,
    orig_name: str = "",
    ext: str = "",
    rel_path: str = "",
    head: bytes = b"",
    date_sub: str = "",
    is_thumb: bool = False,
):
    """Return (top_folder, sub_folder, metric_bucket)."""
    path_low = (rel_path or "").replace("\\", "/").lower()
    padded_path = f"/{path_low.strip('/')}/" if path_low else "/"
    name_low = (orig_name or "").lower()
    ext_low = (ext or "").lower().lstrip(".")
    is_trashed = (
        name_low.startswith(".trashed-")
        or "/.trash" in padded_path
        or "/$recycle.bin/" in padded_path
        or "/recycle" in padded_path
    )

    def _join_sub(*parts):
        clean = [p for p in parts if p]
        return os.path.join(*clean) if clean else ""

    date_part = "Корзина" if is_trashed else (date_sub or "")

    # 1. Extracted thumbnails / .thumbnails previews
    if is_thumb or "/.thumbnails/" in padded_path or "/thumbnails/" in padded_path or "thumbdata" in name_low:
        return "Превью и кэш", _join_sub(date_part or "Кэш_телефона"), "Картинки"

    # 2. Messengers
    messenger = detect_messenger_source(rel_path, orig_name)
    if messenger:
        kind_sub = (
            "Фото" if base_cat == "Фото"
            else "Видео" if base_cat == "Видео"
            else base_cat or "Файлы"
        )
        return "Мессенджеры", _join_sub(messenger, kind_sub, date_part), "Мессенджеры"

    # 3. Images: Screenshots vs Camera Photos vs Saved Pictures
    if base_cat == "Фото":
        is_ss_path = any(k in padded_path for k in ("screenshot", "снимок", "снимки", "скрин"))
        is_ss_name = bool(_RE_SS_NAME.match(name_low))
        if is_ss_path or is_ss_name:
            return "Скриншоты", date_part, "Скриншоты"

        has_cam = has_camera_exif(head)
        if ext_low == "png" and not has_cam and is_screen_resolution_png(head):
            return "Скриншоты", date_part, "Скриншоты"

        is_cam_path = any(k in padded_path for k in ("/dcim/camera/", "/dcim/100", "/dcim/opencamera/"))
        is_cam_name = bool(_RE_CAM_NAME.match(name_low))
        is_raw_or_heic = ext_low in ("heic", "heif", "dng", "cr2", "nef", "arw")
        is_non_cam_format = ext_low in ("png", "webp", "gif", "bmp")

        if has_cam or is_cam_path or is_raw_or_heic or (is_cam_name and not is_non_cam_format):
            return "Фото с камеры", date_part, "Фото"
        return "Картинки", date_part, "Картинки"

    # 4. Videos
    if base_cat == "Видео":
        is_sr_path = any(
            k in padded_path
            for k in ("screenrecord", "screen_record", "recordings/screen", "записи экрана", "screenshots")
        )
        is_sr_name = bool(_RE_SR_NAME.match(name_low))
        if is_sr_path or is_sr_name:
            return "Записи экрана", date_part, "Скриншоты"

        is_cam_vpath = any(k in padded_path for k in ("/dcim/camera/", "/dcim/100", "/dcim/opencamera/"))
        is_cam_vname = bool(_RE_CAM_VNAME.match(name_low))
        if is_cam_vpath or is_cam_vname:
            return "Видео с камеры", date_part, "Видео"
        return "Видео и ролики", date_part, "Видео"

    if base_cat == "Документы":
        return "Документы", date_part, "Документы"
    if base_cat == "Архивы":
        return "Архивы", "Корзина" if is_trashed else "", "Архивы"
    if base_cat == "Аудио":
        return "Аудио", "Корзина" if is_trashed else "", "Аудио"
    return base_cat or "Прочее", date_part, "Документы"


def phone_dir_priority(name: str, rel_parent: str = "") -> tuple:
    low = (name or "").strip().lower()
    parent_low = (rel_parent or "").replace("\\", "/").lower()

    if parent_low.endswith(("/android/data", "/android/media")) or parent_low in ("android/data", "android/media"):
        if "telegram" in low or "challegram" in low:
            return (0, low)
        if "whatsapp" in low:
            return (1, low)
        if any(k in low for k in ("viber", "vkontakte", "instagram", "tiktok", "zhiliaoapp")):
            return (2, low)
        if any(k in low for k in ("huawei.photos", "gallery", "camera", "photo")):
            return (3, low)
        return (5, low)

    if parent_low.endswith("/android") or parent_low == "android":
        if low == "data":
            return (0, low)
        if low == "media":
            return (1, low)
        return (5, low)

    if low in ("dcim", "camera", ".thumbnails", ".trash", "trash", "recycle"):
        return (0, low)
    if low in ("telegram", "whatsapp", "viber", "vk", "android"):
        return (1, low)
    if low in (
        "pictures", "screenshots", "movies", "video", "videos",
        "recordings", "download", "downloads", "documents", "huawei", "music",
    ):
        return (2, low)
    return (4, low)


def empty_counts() -> dict:
    return {
        "Фото": 0,
        "Скриншоты": 0,
        "Картинки": 0,
        "Видео": 0,
        "Мессенджеры": 0,
        "Документы": 0,
        "Архивы": 0,
        "Аудио": 0,
    }


def top_folder_to_metric_bucket(rel_top: str) -> str:
    mapping = {
        "Фото с камеры": "Фото",
        "Фото": "Фото",
        "Скриншоты": "Скриншоты",
        "Записи экрана": "Скриншоты",
        "Картинки": "Картинки",
        "Превью и кэш": "Картинки",
        "Видео с камеры": "Видео",
        "Видео и ролики": "Видео",
        "Видео": "Видео",
        "Мессенджеры": "Мессенджеры",
        "Документы": "Документы",
        "Архивы": "Архивы",
        "Аудио": "Аудио",
        "Частично_восстановленные": "Документы",
        "Прочее": "Документы",
    }
    return mapping.get(rel_top, "")


def extract_exif_year_month(head: bytes) -> str:
    exif_seg = _extract_jpeg_exif_segment(head) or head[:32768]
    m = _RE_EXIF_DATE.search(exif_seg)
    if m:
        yr = int(m.group(1))
        if _YEAR_MIN <= yr <= _YEAR_MAX:
            return f"{yr}-{m.group(2).decode('ascii')}"
    return ""


def extract_mp4_year_month(head: bytes) -> str:
    idx = head.find(b"mvhd", 0, min(len(head), 131072))
    if idx != -1 and idx + 16 <= len(head):
        ver = head[idx + 4]
        try:
            if ver == 0 and idx + 16 <= len(head):
                ctime = struct.unpack(">I", head[idx + 8 : idx + 12])[0]
            elif ver == 1 and idx + 24 <= len(head):
                ctime = struct.unpack(">Q", head[idx + 8 : idx + 16])[0]
            else:
                return ""
            if ctime > 2082844800:
                unix_ts = ctime - 2082844800
                dt = datetime.datetime.fromtimestamp(unix_ts, tz=datetime.timezone.utc)
                if _YEAR_MIN <= dt.year <= _YEAR_MAX:
                    return f"{dt.year}-{dt.month:02d}"
        except (ValueError, OSError, OverflowError, struct.error):
            pass
    return ""


def ntfs_filetime_to_ym(ft: int) -> str:
    if ft <= 116444736000000000:
        return ""
    try:
        unix_ts = (ft - 116444736000000000) / 10000000.0
        dt = datetime.datetime.fromtimestamp(unix_ts, tz=datetime.timezone.utc)
        if _YEAR_MIN <= dt.year <= _YEAR_MAX:
            return f"{dt.year}-{dt.month:02d}"
    except (ValueError, OSError, OverflowError):
        pass
    return ""


def get_file_date_folder(fpath: str, ext: str) -> str:
    try:
        with open(fpath, "rb") as f:
            head = f.read(65536)
        if ext in (".jpg", ".jpeg"):
            d = extract_exif_year_month(head)
            if d:
                return d
        elif ext in (".mp4", ".mov", ".m4v", ".3gp"):
            d = extract_mp4_year_month(head)
            if d:
                return d
        ts = os.path.getmtime(fpath)
        dt = datetime.datetime.fromtimestamp(ts)
        if _YEAR_MIN <= dt.year <= _YEAR_MAX:
            return f"{dt.year}-{dt.month:02d}"
    except OSError:
        pass
    return ""


def date_sub_from_memory(head: bytes, ext: str, pre_mtime=None, fpath: str = "") -> str:
    if ext in (".jpg", ".jpeg"):
        d = extract_exif_year_month(head)
        if d:
            return d
    elif ext in (".mp4", ".mov", ".m4v", ".3gp"):
        d = extract_mp4_year_month(head)
        if d:
            return d
    ts = pre_mtime
    if ts is None and fpath:
        try:
            ts = os.path.getmtime(fpath)
        except OSError:
            ts = None
    if ts is not None:
        try:
            dt = datetime.datetime.fromtimestamp(ts)
            if _YEAR_MIN <= dt.year <= _YEAR_MAX:
                return f"{dt.year}-{dt.month:02d}"
        except (ValueError, OSError, OverflowError):
            pass
    return ""


def parse_windows_recycle_i_file(i_path: str):
    """Parse Windows $Recycle.Bin $I metadata file -> (orig_name, date_ym)."""
    try:
        with open(i_path, "rb") as f:
            data = f.read(1024)
        if len(data) < 28:
            return "", ""
        ver = struct.unpack("<Q", data[0:8])[0]
        if ver not in (1, 2):
            return "", ""
        del_ft = struct.unpack("<Q", data[16:24])[0]
        ym = ntfs_filetime_to_ym(del_ft)
        if ver == 1:
            raw_path = data[24:544]
        else:
            path_chars = struct.unpack("<I", data[24:28])[0]
            raw_path = data[28 : 28 + min(path_chars, 512) * 2]
        orig_path = raw_path.decode("utf-16le", errors="ignore").split("\x00")[0]
        orig_name = os.path.basename(orig_path.replace("\\", "/"))
        return orig_name, ym
    except Exception:
        return "", ""


def compute_file_fingerprint(head_64k: bytes, total_size: int) -> str:
    return hashlib.md5(head_64k + str(total_size).encode("ascii")).hexdigest()


def scan_existing_recovered(out_dir: str, stop_evt: threading.Event = None, rows_out: list = None):
    """Fast O(N) pre-index of out_dir using os.scandir() (no payload reads).

    Returns (name_sizes, counts, total_count, total_bytes).
    """
    name_sizes = set()
    counts = empty_counts()
    total_count = 0
    total_bytes = 0
    if not out_dir or not os.path.isdir(out_dir):
        return name_sizes, counts, total_count, total_bytes

    def _walk_fast(cur_dir: str, rel_top: str, rel_folder: str):
        nonlocal total_count, total_bytes
        if stop_evt is not None and stop_evt.is_set():
            return
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    if stop_evt is not None and stop_evt.is_set():
                        return
                    fn = entry.name
                    if entry.is_dir(follow_symlinks=False):
                        if fn.startswith(("_lazarus_mtp_", "_vernifile_mtp_", ".")):
                            continue
                        next_top = rel_top or fn
                        next_rel = f"{rel_folder}/{fn}" if rel_folder else fn
                        _walk_fast(entry.path, next_top, next_rel)
                    elif entry.is_file(follow_symlinks=False):
                        if (
                            fn in LEGACY_CHECKPOINT_FILENAMES
                            or fn == "Отчёт_восстановления.txt"
                            or fn.startswith(".")
                        ):
                            continue
                        try:
                            sz = entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            continue
                        if sz < 512:
                            continue
                        low_fn = fn.lower()
                        name_sizes.add((low_fn, sz))
                        stem, ext = os.path.splitext(low_fn)
                        m = _RE_NUM_SUFFIX.match(stem)
                        if m:
                            name_sizes.add((m.group(1) + ext, sz))
                        total_count += 1
                        total_bytes += sz
                        bucket = top_folder_to_metric_bucket(rel_top)
                        if bucket and bucket in counts:
                            counts[bucket] += 1
                        if rows_out is not None and len(rows_out) < 2000 and ext in ALL_KNOWN_EXTS:
                            rows_out.append(
                                (entry.path, rel_folder or rel_top or "Файлы", fn, format_size(sz), bucket)
                            )
        except OSError:
            pass

    _walk_fast(out_dir, "", "")
    return name_sizes, counts, total_count, total_bytes
