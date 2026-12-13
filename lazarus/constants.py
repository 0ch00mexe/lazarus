"""Shared constants, file signatures, extensions, and Android zone rules."""

import re

VERSION = "8.2.0"
OFFLINE_ONLY = True

SECTOR_SIZE = 512
READ_BLOCK_SIZE = 16 * 1024 * 1024          # 16 MB sequential scan window
STREAM_COPY_CHUNK = 4 * 1024 * 1024         # 4 MB streaming write chunk
MAX_PHOTO_SIZE = 80 * 1024 * 1024           # 80 MB
MAX_DOC_SIZE = 150 * 1024 * 1024            # 150 MB
MAX_AUDIO_SIZE = 200 * 1024 * 1024          # 200 MB
MAX_VIDEO_SIZE = 64 * 1024 * 1024 * 1024    # 64 GB per video
MIN_FREE_SPACE_BYTES = 256 * 1024 * 1024    # 256 MB safety margin
CHECKPOINT_INTERVAL_BYTES = 128 * 1024 * 1024
CHECKPOINT_INTERVAL_SEC = 6.0

CHECKPOINT_FILENAME = ".lazarus_v8_checkpoint.json"
LEGACY_CHECKPOINT_FILENAMES = (
    ".lazarus_v8_checkpoint.json",
    ".lazarus_v5_checkpoint.json",
    ".vernifile_v5_checkpoint.json",
    ".vernifile_v4_checkpoint.json",
    ".vernifile_v3_checkpoint.json",
)

VALID_ISOBMFF_BOXES = frozenset({
    b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"meta",
    b"uuid", b"pdin", b"styp", b"sidx", b"moof", b"mfra", b"udta",
    b"pnot", b"pict", b"jp2h", b"jp2c", b"meco", b"ssix", b"prft",
})

VIDEO_BRANDS = frozenset({
    b"isom", b"iso2", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42",
    b"M4V ", b"qt  ", b"3gp4", b"3gp5", b"3gp6", b"3g2a",
    b"avc1", b"MSNV", b"ndas", b"ndsc", b"ndsh", b"ndsm", b"ndsp",
    b"ndss", b"ndxc", b"ndxh", b"ndxm", b"ndxp", b"ndxs", b"f4v ",
    b"kddi", b"mmp4", b"XAVC", b"crx ",
})

AUDIO_BRANDS = frozenset({b"M4A ", b"M4B "})

HEIC_BRANDS = frozenset({b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"avif"})

IMAGE_EXTS = frozenset({".jpg", ".jpeg", ".png", ".gif", ".heic", ".heif", ".webp", ".bmp", ".cr2", ".nef", ".dng", ".arw"})
VIDEO_EXTS = frozenset({".mp4", ".mov", ".m4v", ".avi", ".mkv", ".3gp", ".webm", ".mts", ".m2ts"})
DOC_EXTS = frozenset({".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt", ".odt", ".rtf", ".txt"})
ARCHIVE_EXTS = frozenset({".zip", ".rar", ".7z", ".tar", ".gz"})
AUDIO_EXTS = frozenset({".wav", ".mp3", ".m4a", ".flac", ".ogg"})

ALL_KNOWN_EXTS = IMAGE_EXTS | VIDEO_EXTS | DOC_EXTS | ARCHIVE_EXTS | AUDIO_EXTS

EXTENSIONLESS_CANDIDATE_EXTS = (
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".heic",
    ".mp4", ".mov", ".mkv", ".3gp", ".pdf", ".m4a", ".mp3", ".zip",
)

# Shared Android traversal constants (used by both Linux MTP and Windows WPD engines)
ANDROID_MARKERS = frozenset({
    "dcim", "android", "pictures", "download", "downloads",
    "movies", "documents", "telegram", "whatsapp", "huawei", "music",
})

HARD_SKIP_DIRS = frozenset({
    "obb", "code_cache", "lib", "odex", "oat", "dex", "shader", "shaders",
    "webview", "gpu_cache", "gpucache", "crashlytics", "firebase", "logs",
    "log", "metrics", "analytics", "fonts", "font", "app_webview",
    "no_backup", "shared_prefs", "databases", "database", "tombstones",
    "lost+found", "alarms", "notifications", "ringtones", "podcasts",
    ".git", "node_modules", "__pycache__",
    # Heavy app UI/ad/reaction caches that have hundreds of junk subfolders & stall MTP
    "fresco_cache", "fresco_custom_cache", "image_manager_disk_cache",
    "glide_cache", "exoplayer", "msg_reaction_assets", "stickers", "sticker",
    "emoji", "lottie", "monitor", "acache", "tt_ad", "pangle", "ad_cache",
    "splash_ad", "effect", "effects", "ar_effect", "avatar_cache",
    "web_cache", "http_cache", "disk_cache", "volley", "okhttp",
    # Heavy game engine asset folders (thousands of textures/bundles, zero user media)
    "unitycache", "il2cpp", "dragon2017", "assetbundles", "shader_cache",
    "paks", "unrealengine", "ue4game",
})

SKIP_FILE_NAMES = frozenset({
    ".nomedia", "thumbs.db", "desktop.ini", ".ds_store",
})

MEDIA_DIR_RE = re.compile(
    r"(telegram|challegram|whatsapp|viber|vkontakte|instagram|tiktok|gallery|photo|image|video|media|cache|files|thumb|dcim|camera|picture|download)",
    re.IGNORECASE,
)

HANDLED_ANDROID_ROOTS = frozenset({
    "android", "dcim", "camera", "telegram", "whatsapp", "viber", "vk",
    "screenshots", "pictures", "movies", "recordings", "download",
    "downloads", "documents", "huawei", "music",
    "alarms", "notifications", "ringtones", "podcasts",
})

MESSENGER_TOP_DIRS = ("telegram", "whatsapp", "viber", "vk")
CAMERA_TOP_DIRS = ("dcim", "camera")
MEDIA_TOP_DIRS = (
    "screenshots", "pictures", "movies", "recordings",
    "download", "downloads", "documents", "huawei", "music",
)
