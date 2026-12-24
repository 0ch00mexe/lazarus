"""Native NTFS partition auto-detection and deleted $MFT record recovery."""

import hashlib
import os
import struct
import threading
import time

from .carvers import (
    extract_embedded_jpeg_preview,
    verify_full_mft_file_integrity,
    verify_header_matches_ext,
)
from .classify import classify_extension, ntfs_filetime_to_ym
from .constants import MAX_VIDEO_SIZE, STREAM_COPY_CHUNK
from .utils import open_new_binary_nofollow


def _apply_ntfs_fixup(rec: bytearray, bytes_per_sector: int = 512) -> bool:
    if len(rec) < 48 or rec[0:4] != b"FILE":
        return False
    usa_off = struct.unpack_from("<H", rec, 4)[0]
    usa_cnt = struct.unpack_from("<H", rec, 6)[0]
    if usa_off < 42 or usa_cnt < 2 or usa_off + usa_cnt * 2 > len(rec):
        return False
    usn = rec[usa_off : usa_off + 2]
    for i in range(1, usa_cnt):
        sec_end = i * bytes_per_sector - 2
        if sec_end + 2 > len(rec):
            break
        if rec[sec_end : sec_end + 2] != usn:
            return False
        rec[sec_end : sec_end + 2] = rec[usa_off + i * 2 : usa_off + (i + 1) * 2]
    return True


def _decode_ntfs_data_runs(run_bytes: bytes) -> list:
    """Decode NTFS non-resident data runs into [(lcn_or_None, cluster_count), ...]."""
    runs = []
    pos = 0
    cur_lcn = 0
    n = len(run_bytes)
    while pos < n:
        hdr = run_bytes[pos]
        if hdr == 0:
            break
        len_size = hdr & 0x0F
        off_size = (hdr >> 4) & 0x0F
        pos += 1
        if len_size == 0 or len_size > 8 or off_size > 8 or pos + len_size + off_size > n:
            break
        cluster_count = int.from_bytes(run_bytes[pos : pos + len_size], "little", signed=False)
        pos += len_size
        if cluster_count == 0 or cluster_count > 100_000_000:
            break
        if off_size == 0:
            runs.append((None, cluster_count))
        else:
            delta = int.from_bytes(run_bytes[pos : pos + off_size], "little", signed=True)
            pos += off_size
            cur_lcn += delta
            if cur_lcn < 0:
                break
            runs.append((cur_lcn, cluster_count))
    return runs


def find_ntfs_partition_offsets(f) -> list:
    """Auto-detect NTFS partition start offsets on logical volumes and MBR/GPT physical disks."""
    offsets = []
    candidates = [0]
    try:
        f.seek(0)
        sec0 = f.read(512)
        if len(sec0) >= 512 and sec0[3:11] == b"NTFS    ":
            return [0]
        if len(sec0) >= 512 and sec0[510:512] == b"\x55\xaa":
            is_gpt = False
            for i in range(4):
                entry = sec0[446 + i * 16 : 446 + (i + 1) * 16]
                ptype = entry[4]
                lba_start = struct.unpack_from("<I", entry, 8)[0]
                if ptype == 0xEE:
                    is_gpt = True
                elif ptype != 0 and lba_start > 0:
                    candidates.append(lba_start * 512)
            if is_gpt:
                f.seek(512)
                gpt_hdr = f.read(512)
                if len(gpt_hdr) >= 92 and gpt_hdr[0:8] == b"EFI PART":
                    part_lba = struct.unpack_from("<Q", gpt_hdr, 72)[0]
                    num_parts = min(128, struct.unpack_from("<I", gpt_hdr, 80)[0])
                    entry_size = struct.unpack_from("<I", gpt_hdr, 84)[0]
                    if 128 <= entry_size <= 512 and num_parts > 0:
                        f.seek(part_lba * 512)
                        tbl = f.read(num_parts * entry_size)
                        for i in range(num_parts):
                            e = tbl[i * entry_size : (i + 1) * entry_size]
                            if len(e) < 48 or e[0:16] == b"\x00" * 16:
                                continue
                            first_lba = struct.unpack_from("<Q", e, 32)[0]
                            if first_lba > 0:
                                candidates.append(first_lba * 512)
        seen = set()
        for off in candidates:
            if off in seen:
                continue
            seen.add(off)
            try:
                f.seek(off)
                b = f.read(512)
                if len(b) >= 512 and b[3:11] == b"NTFS    ":
                    offsets.append(off)
            except OSError:
                continue
    except OSError:
        pass
    return offsets


def scan_ntfs_deleted_mft(
    f,
    want_categories: set,
    out_path_fn,
    seen_fingerprints: set,
    stop_flag: threading.Event,
    pause_event: threading.Event,
    on_found,
    on_status,
    check_free_space,
    on_broken=None,
    save_partials: bool = True,
    part_offset: int = 0,
):
    """Stage 1: Scan NTFS $MFT for deleted files with real names, dates, and cluster runs.

    Fixes v8.0.7 issues:
      - Checks FILE magic and deleted flags BEFORE allocating bytearray(1024)
      - Removes 250k hard MFT cutoff (supports modern multi-TB NTFS drives)
      - Bounds-checks every attribute unpack & skips compressed/encrypted $DATA
      - Skips individual oversized files instead of setting stop_flag and aborting the scan
      - Passes head_sample to out_path_fn so smart EXIF classification works
    """
    try:
        f.seek(part_offset)
        boot = f.read(512)
    except OSError:
        return 0
    if len(boot) < 512 or boot[3:11] != b"NTFS    ":
        return 0

    bytes_per_sector = struct.unpack_from("<H", boot, 11)[0]
    raw_spc = struct.unpack_from("<b", boot, 13)[0]
    if bytes_per_sector not in (512, 1024, 2048, 4096) or raw_spc == 0:
        return 0
    cluster_size = (1 << (-raw_spc)) if raw_spc < 0 else (bytes_per_sector * raw_spc)
    if cluster_size < bytes_per_sector or cluster_size > 2 * 1024 * 1024:
        return 0
    mft_lcn = struct.unpack_from("<Q", boot, 48)[0]
    raw_rec_size = struct.unpack_from("<b", boot, 64)[0]
    mft_record_size = (1 << (-raw_rec_size)) if raw_rec_size < 0 else raw_rec_size * cluster_size
    if mft_record_size not in (1024, 2048, 4096):
        return 0

    mft_offset = part_offset + mft_lcn * cluster_size
    try:
        f.seek(mft_offset)
        rec0 = bytearray(f.read(mft_record_size))
    except OSError:
        return 0
    if not _apply_ntfs_fixup(rec0, bytes_per_sector):
        return 0

    mft_runs = []
    attr_off = struct.unpack_from("<H", rec0, 20)[0]
    while attr_off + 16 <= len(rec0):
        atype = struct.unpack_from("<I", rec0, attr_off)[0]
        if atype == 0xFFFFFFFF:
            break
        alen = struct.unpack_from("<I", rec0, attr_off + 4)[0]
        if alen < 16 or attr_off + alen > len(rec0):
            break
        non_res = rec0[attr_off + 8]
        if atype == 0x80 and non_res == 1 and alen >= 40:
            run_off = struct.unpack_from("<H", rec0, attr_off + 32)[0]
            if 0 < run_off < alen:
                mft_runs = _decode_ntfs_data_runs(bytes(rec0[attr_off + run_off : attr_off + alen]))
            break
        attr_off += alen

    if not mft_runs:
        mft_runs = [(mft_lcn, 64)]

    on_status("Этап 1/2: Чтение таблицы NTFS ($MFT) — поиск удалённых файлов и имён...")

    recovered_from_mft = 0
    records_checked = 0
    max_mft_records = 5_000_000
    last_status_ts = time.monotonic()

    for run_lcn, run_clusters in mft_runs:
        if stop_flag.is_set() or records_checked >= max_mft_records:
            break
        if run_lcn is None:
            continue
        run_bytes_total = run_clusters * cluster_size
        run_abs = part_offset + run_lcn * cluster_size
        chunk_bytes = 2048 * mft_record_size  # 2 MB MFT chunks (4x fewer seeks!)
        local_off = 0

        while local_off < run_bytes_total and not stop_flag.is_set() and records_checked < max_mft_records:
            while pause_event.is_set() and not stop_flag.is_set():
                time.sleep(0.2)
            if stop_flag.is_set():
                break

            to_read = min(chunk_bytes, run_bytes_total - local_off)
            try:
                f.seek(run_abs + local_off)
                raw_chunk = f.read(to_read)
            except OSError:
                break
            if not raw_chunk:
                break

            chunk_len = len(raw_chunk)
            for rpos in range(0, chunk_len - mft_record_size + 1, mft_record_size):
                if stop_flag.is_set():
                    break
                records_checked += 1
                if records_checked % 4096 == 0:
                    now = time.monotonic()
                    if now - last_status_ts >= 0.25:
                        last_status_ts = now
                        on_status(
                            f"Этап 1/2 (NTFS MFT): проверено {records_checked:,} записей · восстановлено: {recovered_from_mft}"
                        )

                # Zero-copy fast rejection of ~95% active/non-FILE records!
                if raw_chunk[rpos : rpos + 4] != b"FILE":
                    continue
                flags = struct.unpack_from("<H", raw_chunk, rpos + 22)[0]
                if (flags & 0x03) != 0:  # Must be deleted (bit0=0) AND regular file (bit1=0)
                    continue

                rec = bytearray(raw_chunk[rpos : rpos + mft_record_size])
                if not _apply_ntfs_fixup(rec, bytes_per_sector):
                    continue

                best_name = ""
                best_ns = -1
                date_folder = ""
                resident_data = None
                data_runs = None
                real_size = 0
                is_compressed_or_encrypted = False

                aoff = struct.unpack_from("<H", rec, 20)[0]
                while aoff + 16 <= len(rec):
                    atype = struct.unpack_from("<I", rec, aoff)[0]
                    if atype == 0xFFFFFFFF:
                        break
                    alen = struct.unpack_from("<I", rec, aoff + 4)[0]
                    if alen < 16 or aoff + alen > len(rec):
                        break
                    non_res = rec[aoff + 8]
                    name_len = rec[aoff + 9]

                    if atype == 0x30 and non_res == 0 and alen >= 24:
                        val_off = struct.unpack_from("<H", rec, aoff + 20)[0]
                        fn_base = aoff + val_off
                        if fn_base + 66 <= aoff + alen:
                            ctime = struct.unpack_from("<Q", rec, fn_base + 8)[0]
                            fn_len = rec[fn_base + 64]
                            fn_ns = rec[fn_base + 65]
                            if fn_base + 66 + fn_len * 2 <= aoff + alen:
                                candidate = rec[fn_base + 66 : fn_base + 66 + fn_len * 2].decode(
                                    "utf-16le", errors="ignore"
                                )
                                if fn_ns in (1, 3) or best_ns == -1:
                                    best_name = candidate
                                    best_ns = fn_ns
                                    if not date_folder:
                                        date_folder = ntfs_filetime_to_ym(ctime)

                    elif atype == 0x80 and name_len == 0:
                        attr_flags = struct.unpack_from("<H", rec, aoff + 12)[0]
                        if attr_flags & 0x4001:  # Compressed (0x0001) or Encrypted (0x4000)
                            is_compressed_or_encrypted = True
                            break
                        if non_res == 0 and alen >= 24:
                            val_len = struct.unpack_from("<I", rec, aoff + 16)[0]
                            val_off = struct.unpack_from("<H", rec, aoff + 20)[0]
                            if aoff + val_off + val_len <= aoff + alen:
                                resident_data = bytes(rec[aoff + val_off : aoff + val_off + val_len])
                                real_size = val_len
                        elif non_res == 1 and alen >= 56:
                            real_size = struct.unpack_from("<Q", rec, aoff + 48)[0]
                            run_off = struct.unpack_from("<H", rec, aoff + 32)[0]
                            if 0 < run_off < alen:
                                data_runs = _decode_ntfs_data_runs(bytes(rec[aoff + run_off : aoff + alen]))

                    aoff += alen

                min_mft_size = 64 if resident_data is not None else 512
                if is_compressed_or_encrypted or not best_name or real_size < min_mft_size or real_size > MAX_VIDEO_SIZE:
                    continue
                if best_name.startswith(("$", "._")):
                    continue

                ext = os.path.splitext(best_name)[1].lower()
                cat, uses_date = classify_extension(ext)
                if not cat or cat not in want_categories:
                    continue

                # Skip single oversized file instead of aborting the whole scan
                if not check_free_space(real_size):
                    continue

                head_sample = b""
                if resident_data is not None:
                    head_sample = resident_data[:65536]
                elif data_runs and data_runs[0][0] is not None:
                    try:
                        f.seek(part_offset + data_runs[0][0] * cluster_size)
                        head_sample = f.read(min(65536, real_size))
                    except OSError:
                        continue
                else:
                    continue

                if not verify_header_matches_ext(head_sample, ext):
                    if on_broken:
                        on_broken()
                    continue

                fp = hashlib.md5(head_sample[:65536] + str(real_size).encode("ascii")).hexdigest()
                if fp in seen_fingerprints:
                    continue

                sub = date_folder if uses_date else ("PDF" if ext == ".pdf" else ("Office" if cat == "Документы" else ""))
                dest_path = out_path_fn(cat, sub, ext.lstrip("."), best_name, head_sample)
                aborted_mid_write = False
                try:
                    with open_new_binary_nofollow(dest_path) as wf:
                        if resident_data is not None:
                            wf.write(resident_data)
                        else:
                            remaining = real_size
                            sparse_written = 0
                            for lcn, ccount in data_runs:
                                if remaining <= 0 or stop_flag.is_set():
                                    break
                                run_len = min(remaining, ccount * cluster_size)
                                if lcn is None:
                                    # Cap sparse zero runs at 64 MB to avoid bogus 64 GB zero fills
                                    if sparse_written + run_len > 64 * 1024 * 1024:
                                        aborted_mid_write = True
                                        break
                                    z_left = run_len
                                    while z_left > 0 and not stop_flag.is_set():
                                        z_chunk = min(z_left, STREAM_COPY_CHUNK)
                                        wf.write(b"\x00" * z_chunk)
                                        z_left -= z_chunk
                                        remaining -= z_chunk
                                        sparse_written += z_chunk
                                else:
                                    f.seek(part_offset + lcn * cluster_size)
                                    left_in_run = run_len
                                    while left_in_run > 0 and not stop_flag.is_set():
                                        buf = f.read(min(STREAM_COPY_CHUNK, left_in_run))
                                        if not buf:
                                            break
                                        wf.write(buf)
                                        left_in_run -= len(buf)
                                        remaining -= len(buf)
                            if stop_flag.is_set() and remaining > 0:
                                aborted_mid_write = True

                    written_sz = os.path.getsize(dest_path)
                    if aborted_mid_write or written_sz < min(real_size, 4096):
                        os.remove(dest_path)
                        if on_broken and not aborted_mid_write:
                            on_broken()
                        continue

                    is_raw_photo = ext in (".nef", ".cr2", ".dng", ".arw")
                    is_intact = verify_full_mft_file_integrity(dest_path, ext)

                    if is_intact:
                        if is_raw_photo:
                            prev_jpg = extract_embedded_jpeg_preview(dest_path, is_jpeg_source=False)
                            if prev_jpg and check_free_space(len(prev_jpg)):
                                base_no_ext = os.path.splitext(best_name)[0]
                                prev_path = out_path_fn("Фото", "Превью_RAW", "jpg", f"{base_no_ext}_preview.jpg", prev_jpg[:65536])
                                try:
                                    with open_new_binary_nofollow(prev_path) as pf:
                                        pf.write(prev_jpg)
                                    on_found(prev_path, "JPG (RAW)", len(prev_jpg), "Фото")
                                except OSError:
                                    pass
                    else:
                        if save_partials:
                            if ext in (".jpg", ".jpeg") or is_raw_photo:
                                prev_jpg = extract_embedded_jpeg_preview(
                                    dest_path, is_jpeg_source=(ext in (".jpg", ".jpeg"))
                                )
                                if prev_jpg and check_free_space(len(prev_jpg)):
                                    base_no_ext = os.path.splitext(best_name)[0]
                                    prev_path = out_path_fn(
                                        "Фото", "Превью_из_битых", "jpg", f"{base_no_ext}_preview.jpg", prev_jpg[:65536]
                                    )
                                    try:
                                        with open_new_binary_nofollow(prev_path) as pf:
                                            pf.write(prev_jpg)
                                        on_found(prev_path, "JPG (Превью)", len(prev_jpg), "Фото")
                                    except OSError:
                                        pass
                            partial_dest = out_path_fn("Частично_восстановленные", cat, ext.lstrip("."), best_name, head_sample)
                            try:
                                os.replace(dest_path, partial_dest)
                                dest_path = partial_dest
                            except OSError:
                                pass
                            seen_fingerprints.add(fp)
                            recovered_from_mft += 1
                            on_found(dest_path, f"{ext.lstrip('.').upper()} (Част.)", written_sz, cat)
                            continue
                        else:
                            os.remove(dest_path)
                            if on_broken:
                                on_broken()
                            continue
                except OSError:
                    try:
                        if os.path.exists(dest_path):
                            os.remove(dest_path)
                    except OSError:
                        pass
                    continue

                seen_fingerprints.add(fp)
                recovered_from_mft += 1
                on_found(dest_path, ext.lstrip(".").upper(), written_sz, cat)

            local_off += to_read

    return recovered_from_mft
