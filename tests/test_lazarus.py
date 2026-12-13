"""Unit and integration tests for Lazarus offline recovery core."""

import os
import struct
import tempfile
import threading
import unittest
import zlib

from lazarus.carvers import (
    find_earliest_signature,
    parse_strict_jpeg_buffer,
    parse_strict_png_buffer,
)
from lazarus.checkpoint import (
    ThrottledCheckpoint,
    clear_checkpoint,
    load_disk_checkpoint,
    load_phone_checkpoint,
    save_checkpoint,
)
from lazarus.classify import (
    classify_smart,
    empty_counts,
    has_camera_exif,
    is_junk_android_pkg,
    scan_existing_recovered,
)
from lazarus.devices import _parse_gio_mount_li_mtp
from lazarus.disk_engine import run_disk_worker
from lazarus.io_reader import SectorAlignedReader
from lazarus.phone_engine import _parse_gio_list_output, process_phone_file, run_phone_worker
from lazarus.utils import is_same_storage


def _make_valid_jpeg(width=128, height=96, fill_ff_before_eoi=False, extra_app1=b"") -> bytes:
    # Minimal valid SOI -> APP1? -> SOF0 -> SOS -> payload -> EOI (>= 8.5 KB)
    out = bytearray(b"\xff\xd8")
    if extra_app1:
        seg = b"\xff\xe1" + struct.pack(">H", len(extra_app1) + 2) + extra_app1
        out.extend(seg)
    else:
        app0 = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        out.extend(b"\xff\xe0" + struct.pack(">H", len(app0) + 2) + app0)
    sof0_body = struct.pack(">BHHB", 8, height, width, 1) + b"\x01\x11\x00"
    out.extend(b"\xff\xc0" + struct.pack(">H", len(sof0_body) + 2) + sof0_body)
    sos_body = b"\x01\x01\x00\x00\x3f\x00"
    out.extend(b"\xff\xda" + struct.pack(">H", len(sos_body) + 2) + sos_body)
    # 9000 bytes of entropy data (avoiding stray 0xFF)
    out.extend(b"\x55" * 9000)
    if fill_ff_before_eoi:
        out.extend(b"\xff\xff\xd9")
    else:
        out.extend(b"\xff\xd9")
    return bytes(out)


def _make_valid_png(width=64, height=64) -> bytes:
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(data, zlib.crc32(ctype)) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00" * (width * height * 3))
    # Pad IDAT with a valid tEXt chunk so total size >= 512 bytes
    text = b"Comment\x00" + (b"LazarusTest" * 60)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"tEXt", text) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _make_valid_mp4(brand=b"isom", payload_size=20000) -> bytes:
    ftyp = struct.pack(">I4s4sI4s", 20, b"ftyp", brand, 0, b"mp42")
    moov = struct.pack(">I4s", 16, b"moov") + (b"\x00" * 8)
    mdat = struct.pack(">I4s", 8 + payload_size, b"mdat") + (b"\x11" * payload_size)
    return ftyp + moov + mdat


class _FakeApp:
    """Headless test harness mimicking LazarusApp worker callbacks without Tkinter."""

    def __init__(self, out_dir: str):
        self.out_dir = out_dir
        self.stop_flag = threading.Event()
        self.pause_event = threading.Event()
        self.selected_source = None
        self.found_count = 0
        self.recovered_bytes = 0
        self.skipped_broken = 0
        self.file_seq = 0
        self.counts = empty_counts()
        self.found_rows = []
        self.finished = None
        self._created_dirs = set()

    def post_progress(self, pct: float, text: str):
        pass

    def post_finish(self, scanned: int, completed_cleanly: bool, reason: str = ""):
        self.finished = (scanned, completed_cleanly, reason)

    def inc_skipped_broken(self):
        self.skipped_broken += 1

    def get_metrics_snapshot(self):
        return dict(self.counts), self.found_count, self.recovered_bytes, self.file_seq

    def seed_existing_metrics(self, counts, total_count, total_bytes, rows):
        self.counts = dict(counts)
        self.found_count = total_count
        self.recovered_bytes = total_bytes

    def get_phone_zones(self):
        return {"messengers": True, "camera": True, "media": True, "other_android": True}

    def check_dest_free_space(self, out_dir: str, need_bytes: int) -> bool:
        return True

    def make_sorted_path(self, out_dir: str, cat: str, sub: str, ext_no_dot: str, orig_name: str = "") -> str:
        target = os.path.join(out_dir, cat, sub) if sub else os.path.join(out_dir, cat)
        os.makedirs(target, exist_ok=True)
        self.file_seq += 1
        base = os.path.splitext(os.path.basename(orig_name))[0] if orig_name else f"file_{self.file_seq:05d}"
        cand = os.path.join(target, f"{base}.{ext_no_dot}")
        while os.path.exists(cand):
            self.file_seq += 1
            cand = os.path.join(target, f"{base}_{self.file_seq}.{ext_no_dot}")
        return cand

    def record_found(self, out_dir: str, dest_path: str, ext_upper: str, fsize: int, metric_bucket: str):
        self.found_count += 1
        self.recovered_bytes += fsize
        if metric_bucket in self.counts:
            self.counts[metric_bucket] += 1
        self.found_rows.append((dest_path, ext_upper, fsize, metric_bucket))

    def process_phone_file(self, *args, **kwargs):
        return process_phone_file(self, *args, **kwargs)

    def write_report(self, out_dir: str, src_name: str, scanned_bytes: int, completed: bool):
        pass


class TestCarversAndClassification(unittest.TestCase):
    def test_jpeg_fill_ff_before_eoi(self):
        jpg = _make_valid_jpeg(fill_ff_before_eoi=True)
        res = parse_strict_jpeg_buffer(jpg, 0)
        self.assertIsNotNone(res)
        self.assertNotEqual(res, "NEED_MORE")
        end_len, payload, _ = res
        self.assertEqual(end_len, len(jpg))
        self.assertEqual(payload, jpg)

    def test_png_strict_parser_and_crc_reject(self):
        png = _make_valid_png()
        res = parse_strict_png_buffer(png, 0)
        self.assertIsNotNone(res)
        self.assertEqual(res[0], len(png))
        # Corrupt one byte inside IDAT -> must reject
        bad = bytearray(png)
        bad[-20] ^= 0xFF
        self.assertIsNone(parse_strict_png_buffer(bytes(bad), 0))

    def test_has_camera_exif_ignores_entropy_noise(self):
        # Empty Exif APP1 + random-looking 0x9003 bytes INSIDE compressed JPEG entropy data
        minimal_exif = b"Exif\x00\x00II*\x00\x08\x00\x00\x00\x00\x00\x00\x00"
        jpg = bytearray(_make_valid_jpeg(extra_app1=minimal_exif))
        # Inject 0x03 0x90 into entropy data after SOS
        jpg[-200:-198] = b"\x03\x90"
        self.assertFalse(has_camera_exif(bytes(jpg)))

        # Real camera brand in APP1 must match
        cam_exif = b"Exif\x00\x00II*\x00\x08\x00\x00\x00\x00\x00HUAWEI P50"
        jpg_cam = _make_valid_jpeg(extra_app1=cam_exif)
        self.assertTrue(has_camera_exif(jpg_cam))

    def test_earliest_signature_does_not_skip_earlier_jpg(self):
        jpg = _make_valid_jpeg()
        mp4 = _make_valid_mp4()
        buf = (b"\x00" * 512) + jpg + (b"\x00" * 512) + mp4
        idx, kind = find_earliest_signature(buf, 0, {"Фото", "Видео"})
        self.assertEqual(kind, "jpg")
        self.assertEqual(idx, 512)

    def test_classify_smart_messengers_and_trash(self):
        top, sub, bucket = classify_smart("Фото", "photo_2026-04-01_12-00-00.jpg", "jpg", "Android/data/org.telegram.messenger/cache")
        self.assertEqual(top, "Мессенджеры")
        self.assertIn("Telegram", sub)
        self.assertEqual(bucket, "Мессенджеры")

        top2, sub2, _ = classify_smart("Фото", ".trashed-1710000000-IMG_001.jpg", "jpg", "DCIM/Camera")
        self.assertEqual(sub2, "Корзина")

        self.assertTrue(is_junk_android_pkg("com.mobilelegends.hwag"))
        self.assertTrue(is_junk_android_pkg("com.miHoYo.GenshinImpact"))
        self.assertFalse(is_junk_android_pkg("org.telegram.messenger"))


class TestGioListAndCheckpointing(unittest.TestCase):
    def test_parse_gio_list_output(self):
        sample = (
            "DCIM\t0\t(directory)\ttime::modified=1700000000\n"
            "IMG_0001.jpg\t2457600\t(regular)\ttime::modified=1700000123\n"
            ".trashed-123-IMG_0002.jpg\t150000\t(regular)\ttime::modified=1700000456\n"
            "tiny.jpg\t512\t(regular)\ttime::modified=1700000789\n"
            "notes.json\t8192\t(regular)\ttime::modified=1700000999\n"
        )
        dirs, files = _parse_gio_list_output(sample, "/run/user/1000/gvfs/mtp:host=TEST", "DCIM/Camera", {".jpg"}, True)
        self.assertEqual(len(dirs), 1)
        self.assertEqual(dirs[0][0], "DCIM")
        names = [f[0] for f in files]
        self.assertIn("IMG_0001.jpg", names)
        self.assertIn(".trashed-123-IMG_0002.jpg", names)
        self.assertNotIn("tiny.jpg", names)
        self.assertNotIn("notes.json", names)

    def test_parse_gio_mount_li_unmounted_mtp_phone(self):
        sample = (
            "Volume(0): Demo Phone\n"
            "  Type: GProxyVolume (GProxyVolumeMonitorMTP)\n"
            "  activation_root=mtp://TESTPHONE_MODEL_0000000000000000/\n"
            "  can_mount=1\n"
        )
        vols = _parse_gio_mount_li_mtp(sample)
        self.assertEqual(len(vols), 1)
        self.assertEqual(vols[0]["name"], "Demo Phone")
        self.assertEqual(vols[0]["uri"], "mtp://TESTPHONE_MODEL_0000000000000000/")
        self.assertEqual(vols[0]["gvfs_name"], "mtp:host=TESTPHONE_MODEL_0000000000000000")

    def test_checkpoint_compact_and_throttled(self):
        with tempfile.TemporaryDirectory() as td:
            cp = ThrottledCheckpoint(td, min_interval_sec=60.0, min_updates=5)
            for i in range(4):
                self.assertFalse(cp.maybe_save(lambda i=i: {"kind": "phone_mtp", "device": "/mtp/phone", "done_files": [f"a/{i}"]}))
            self.assertTrue(cp.maybe_save(lambda: {"kind": "phone_mtp", "device": "/mtp/phone", "done_files": ["a/4"], "found_count": 5}))
            loaded = load_phone_checkpoint(td, kind="phone", device="/mtp/phone")
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["found_count"], 5)
            clear_checkpoint(td)
            self.assertIsNone(load_phone_checkpoint(td, kind="phone", device="/mtp/phone"))

            save_checkpoint(td, {"kind": "disk", "device": "/dev/sdb1", "offset": 65536, "found_count": 3})
            dcp = load_disk_checkpoint(td, "/dev/sdb1")
            self.assertIsNotNone(dcp)
            self.assertEqual(dcp["offset"], 65536)


class TestEndToEndEngines(unittest.TestCase):
    def test_disk_worker_recovers_both_jpg_and_mp4_in_same_chunk(self):
        with tempfile.TemporaryDirectory() as td:
            img_path = os.path.join(td, "disk.img")
            out_dir = os.path.join(td, "out")
            os.makedirs(out_dir, exist_ok=True)
            jpg = _make_valid_jpeg()
            mp4 = _make_valid_mp4()
            m4a = _make_valid_mp4(brand=b"M4A ", payload_size=18000)
            with open(img_path, "wb") as f:
                f.write(b"\x00" * 4096)
                f.write(jpg)
                f.write(b"\x00" * 4096)
                f.write(mp4)
                f.write(b"\x00" * 4096)
                f.write(m4a)
                f.write(b"\x00" * 4096)

            app = _FakeApp(out_dir)
            src = {"kind": "disk", "device": img_path, "mount": "", "size": os.path.getsize(img_path)}
            run_disk_worker(app, src, out_dir, {"Фото", "Видео", "Аудио"}, 0, True, True, True)
            self.assertIsNotNone(app.finished)
            self.assertTrue(app.finished[1])
            exts = {r[1] for r in app.found_rows}
            self.assertIn("JPG", exts)
            self.assertIn("MP4", exts)
            self.assertIn("M4A", exts)

    def test_phone_worker_android_layout_and_dedup(self):
        with tempfile.TemporaryDirectory() as td:
            phone = os.path.join(td, "mock_phone")
            out_dir = os.path.join(td, "recovered")
            os.makedirs(os.path.join(phone, "DCIM", "Camera"), exist_ok=True)
            os.makedirs(os.path.join(phone, "Android", "data", "org.telegram.messenger", "cache"), exist_ok=True)
            os.makedirs(out_dir, exist_ok=True)

            jpg1 = _make_valid_jpeg(width=120, height=90)
            jpg2 = _make_valid_jpeg(width=200, height=150)
            with open(os.path.join(phone, "DCIM", "Camera", "IMG_20260401_001.jpg"), "wb") as f:
                f.write(jpg1)
            # Extensionless Telegram cached JPEG + junk JSON
            with open(os.path.join(phone, "Android", "data", "org.telegram.messenger", "cache", "tg_blob_1"), "wb") as f:
                f.write(jpg2)
            with open(os.path.join(phone, "Android", "data", "org.telegram.messenger", "cache", "junk.json"), "wb") as f:
                f.write(b'{"a":1}' * 1000)

            app = _FakeApp(out_dir)
            src = {"kind": "phone", "device": phone, "mount": phone}
            run_phone_worker(app, src, out_dir, {"Фото", "Видео"}, resume_cp=None)
            self.assertIsNotNone(app.finished)
            self.assertTrue(app.finished[1])
            self.assertEqual(app.found_count, 2)

            # Re-running into same out_dir must pre-index & skip existing files (no duplicates!)
            app2 = _FakeApp(out_dir)
            run_phone_worker(app2, src, out_dir, {"Фото", "Видео"}, resume_cp=None)
            self.assertEqual(app2.found_count, 2)
            ns, _, cnt, _ = scan_existing_recovered(out_dir)
            self.assertEqual(cnt, 2)
            self.assertTrue(len(ns) >= 2)

    def test_sector_aligned_reader_sequential_and_same_storage(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "blob.bin")
            data = bytes(range(256)) * 40
            with open(p, "wb") as f:
                f.write(data)
            with SectorAlignedReader(p, total_size=len(data)) as r:
                self.assertEqual(r.read(100), data[:100])
                self.assertEqual(r.read(200), data[100:300])
                r.seek(500)
                self.assertEqual(r.read(50), data[500:550])
            self.assertTrue(is_same_storage(os.path.join(td, "sub"), td))

    def test_symlink_skipped_in_phone_file_processing(self):
        with tempfile.TemporaryDirectory() as td:
            real_jpg = os.path.join(td, "real.jpg")
            link_jpg = os.path.join(td, "evil_link.jpg")
            out_dir = os.path.join(td, "out")
            os.makedirs(out_dir, exist_ok=True)
            with open(real_jpg, "wb") as f:
                f.write(_make_valid_jpeg())
            os.symlink(real_jpg, link_jpg)
            app = _FakeApp(out_dir)
            got = process_phone_file(app, link_jpg, "evil_link.jpg", out_dir, {"Фото"}, set())
            self.assertEqual(got, 0)
            self.assertEqual(app.found_count, 0)

    def test_phone_checkpoint_case_insensitive_cyrillic_and_skip_fresco(self):
        with tempfile.TemporaryDirectory() as td:
            phone = os.path.join(td, "mock_huawei")
            out_dir = os.path.join(td, "out")
            os.makedirs(os.path.join(phone, "Внутренняя память", "DCIM", "Camera"), exist_ok=True)
            os.makedirs(os.path.join(phone, "Внутренняя память", "Android", "data", "com.zhiliaoapp.musically", "cache", "fresco_cache", "01"), exist_ok=True)
            os.makedirs(out_dir, exist_ok=True)

            jpg_cam = _make_valid_jpeg(width=140, height=100)
            jpg_fresco = _make_valid_jpeg(width=110, height=80)
            with open(os.path.join(phone, "Внутренняя память", "DCIM", "Camera", "IMG_SKIP.JPG"), "wb") as f:
                f.write(jpg_cam)
            with open(os.path.join(phone, "Внутренняя память", "Android", "data", "com.zhiliaoapp.musically", "cache", "fresco_cache", "01", "junk.jpg"), "wb") as f:
                f.write(jpg_fresco)

            # Pre-block with mixed-case Cyrillic path — must match case-insensitively on resume!
            resume_cp = {
                "kind": "phone_mtp",
                "device": phone,
                "blocked_items": ["Внутренняя память/DCIM/Camera/IMG_SKIP.JPG"],
                "done_files": [],
                "done_dirs": [],
            }
            app = _FakeApp(out_dir)
            src = {"kind": "phone", "device": phone, "mount": phone}
            run_phone_worker(app, src, out_dir, {"Фото"}, resume_cp=resume_cp)
            # Both IMG_SKIP.JPG (blocked case-insensitively) AND fresco_cache/junk.jpg (HARD_SKIP_DIRS) must be skipped!
            self.assertEqual(app.found_count, 0)


if __name__ == "__main__":
    unittest.main()
