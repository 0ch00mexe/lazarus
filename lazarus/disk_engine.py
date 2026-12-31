"""Disk, USB flash, SD card, and raw image recovery engine (Stages 0, 1, and 2)."""

import hashlib
import os
import stat
import struct
import sys
import time

from .carvers import (
    SKIP_DUPLICATE,
    carve_ebml_mkv_webm,
    carve_isobmff_64gb,
    carve_riff_media,
    detect_office_zip_ext,
    extract_embedded_jpeg_preview,
    find_earliest_signature,
    parse_strict_jpeg_buffer,
    parse_strict_png_buffer,
)
from .checkpoint import ThrottledCheckpoint
from .classify import classify_smart, parse_windows_recycle_i_file
from .constants import (
    CHECKPOINT_INTERVAL_BYTES,
    CHECKPOINT_INTERVAL_SEC,
    MAX_DOC_SIZE,
    MAX_PHOTO_SIZE,
    READ_BLOCK_SIZE,
    SECTOR_SIZE,
)
from .devices import get_source_total_size
from .io_reader import SectorAlignedReader
from .ntfs import find_ntfs_partition_offsets, scan_ntfs_deleted_mft
from .utils import format_eta, format_size, get_effective_user_home, open_new_binary_nofollow


def scan_recycle_and_trash(app, mount_dir: str, out_dir: str, want_cats: set, seen: set):
    """Stage 0: Instant recovery from Windows $Recycle.Bin and Linux/macOS Trash (pause-aware)."""
    candidates = []
    if mount_dir and os.path.isdir(mount_dir):
        if sys.platform.startswith("win"):
            candidates.append(os.path.join(mount_dir, "$Recycle.Bin"))
        else:
            try:
                for entry in os.scandir(mount_dir):
                    if entry.is_dir(follow_symlinks=False) and entry.name.startswith((".Trash", ".Trashes")):
                        candidates.append(entry.path)
            except OSError:
                pass

    # On Linux, also check the real desktop user's ~/.local/share/Trash/files when scanning root/home
    eff_home = get_effective_user_home()
    if sys.platform.startswith("linux") and mount_dir in ("/", eff_home, os.path.expanduser("~"), "/home"):
        user_trash = os.path.join(eff_home, ".local", "share", "Trash", "files")
        if os.path.isdir(user_trash) and user_trash not in candidates:
            candidates.append(user_trash)

    recovered = 0
    for root_trash in candidates:
        if not os.path.isdir(root_trash) or app.stop_flag.is_set():
            continue
        app.post_progress(1.0, f"Этап 0: Проверка корзины ({os.path.basename(root_trash)})...")
        for r, _, fnames in os.walk(root_trash):
            if app.stop_flag.is_set():
                break
            for fn in fnames:
                if app.stop_flag.is_set():
                    break
                while app.pause_event.is_set() and not app.stop_flag.is_set():
                    time.sleep(0.2)
                if app.stop_flag.is_set():
                    break
                if fn.startswith("$I"):
                    continue
                full = os.path.join(r, fn)
                try:
                    st = os.lstat(full)
                    if not stat.S_ISREG(st.st_mode):
                        continue
                except OSError:
                    continue
                orig_name = fn
                if fn.startswith("$R"):
                    i_meta = os.path.join(r, "$I" + fn[2:])
                    if not os.path.islink(i_meta) and os.path.isfile(i_meta):
                        parsed_name, _ = parse_windows_recycle_i_file(i_meta)
                        if parsed_name:
                            orig_name = parsed_name
                got = app.process_phone_file(
                    full,
                    orig_name,
                    out_dir,
                    want_cats,
                    seen,
                    move_file=False,
                    rel_path=r,
                    pre_size=st.st_size,
                    pre_mtime=st.st_mtime,
                )
                if got > 0:
                    recovered += 1
    return recovered


def run_disk_worker(
    app,
    src: dict,
    out_dir: str,
    want_cats: set,
    start_offset: int,
    skip_mft: bool,
    run_deep: bool,
    save_partials: bool = True,
):
    """Full 3-stage disk / USB / SD / raw image recovery worker."""
    dev = src["device"]
    total_size = src.get("size", 0) or get_source_total_size(dev)
    scanned = start_offset
    completed_cleanly = False
    stop_reason = ""
    seen_fingerprints = set()
    cp_writer = ThrottledCheckpoint(out_dir, min_interval_sec=CHECKPOINT_INTERVAL_SEC, min_updates=4)
    last_cp_offset = start_offset
    last_progress_ts = 0.0

    def out_path_fn(cat, sub, ext_no_dot, orig_name="", head=b""):
        if cat == "Частично_восстановленные":
            return app.make_sorted_path(out_dir, cat, sub, ext_no_dot, orig_name)
        top_f, sub_f, _ = classify_smart(
            cat, orig_name=orig_name, ext=ext_no_dot, rel_path="", head=head, date_sub=sub
        )
        return app.make_sorted_path(out_dir, top_f, sub_f, ext_no_dot, orig_name)

    def check_space(need_bytes: int) -> bool:
        return app.check_dest_free_space(out_dir, need_bytes)

    def on_found(dest_path, ext_upper, fsize, cat):
        app.record_found(out_dir, dest_path, ext_upper, fsize, cat)

    def on_status(msg):
        app.post_progress(3.0 if start_offset == 0 else min(98.0, (scanned / max(1, total_size)) * 100.0), msg)

    def on_broken():
        app.inc_skipped_broken()

    def _build_disk_cp(offset_val: int):
        counts_snap, found_snap, rec_bytes_snap, seq_snap = app.get_metrics_snapshot()
        return {
            "kind": "disk",
            "device": dev,
            "offset": offset_val,
            "found_count": found_snap,
            "recovered_bytes": rec_bytes_snap,
            "file_seq": seq_snap,
            "counts": counts_snap,
        }

    f = None
    try:
        # Stage 0: Recycle Bin / Trash (check primary mount and any child mounts on whole disks)
        stage0_mounts = []
        if src.get("mount"):
            stage0_mounts.append(src["mount"])
        for m in src.get("mounts") or ():
            if m and m not in stage0_mounts:
                stage0_mounts.append(m)
        if start_offset == 0 and stage0_mounts and not app.stop_flag.is_set():
            for mnt in stage0_mounts:
                if app.stop_flag.is_set():
                    break
                scan_recycle_and_trash(app, mnt, out_dir, want_cats, seen_fingerprints)

        f = SectorAlignedReader(dev, total_size=total_size)
        if True:
            # Stage 1: Native NTFS $MFT
            if not skip_mft and start_offset == 0 and not app.stop_flag.is_set():
                try:
                    ntfs_parts = find_ntfs_partition_offsets(f)
                    if ntfs_parts:
                        for pidx, poff in enumerate(ntfs_parts):
                            if app.stop_flag.is_set():
                                break
                            if len(ntfs_parts) > 1:
                                on_status(f"Этап 1/2: Поиск в NTFS-разделе {pidx + 1} из {len(ntfs_parts)}...")
                            scan_ntfs_deleted_mft(
                                f,
                                want_cats,
                                out_path_fn,
                                seen_fingerprints,
                                app.stop_flag,
                                app.pause_event,
                                on_found,
                                on_status,
                                check_space,
                                on_broken=on_broken,
                                save_partials=save_partials,
                                part_offset=poff,
                            )
                except OSError:
                    pass

            if not run_deep or app.stop_flag.is_set():
                completed_cleanly = not app.stop_flag.is_set()
                return

            # Stage 2: Deep sector carving with earliest-offset search (zero skipped files!)
            cur_offset = start_offset
            cur_read_size = READ_BLOCK_SIZE
            consec_errors = 0
            last_err_offset = -1
            same_offset_errors = 0
            bad_sectors_skipped = 0
            t0 = time.monotonic()
            base_offset = cur_offset

            while not app.stop_flag.is_set():
                if total_size > 0 and cur_offset >= total_size:
                    completed_cleanly = True
                    break
                while app.pause_event.is_set() and not app.stop_flag.is_set():
                    time.sleep(0.2)
                if app.stop_flag.is_set():
                    break

                try:
                    f.seek(cur_offset)
                    chunk = f.read(cur_read_size)
                    if not chunk:
                        completed_cleanly = True
                        break
                    if cur_read_size < READ_BLOCK_SIZE:
                        cur_read_size = min(READ_BLOCK_SIZE, cur_read_size * 2)

                    block_offset = cur_offset
                    n = len(chunk)
                    pos = 0
                    next_offset = block_offset + n

                    while pos < n and not app.stop_flag.is_set():
                        sig_idx, sig_kind = find_earliest_signature(chunk, pos, want_cats)
                        if sig_idx == -1:
                            break

                        if sig_kind == "ftyp":
                            bstart = sig_idx
                            if bstart + 12 <= n:
                                sz_box = struct.unpack_from(">I", chunk, bstart)[0]
                                if 16 <= sz_box <= 256:
                                    abs_pos = block_offset + bstart
                                    res = carve_isobmff_64gb(
                                        f, abs_pos, out_path_fn, app.stop_flag, check_space,
                                        seen_fingerprints, want_cats=want_cats, mem_buf=chunk, mem_off=bstart,
                                    )
                                    if res:
                                        dest, cat, ext_u, fsz = res
                                        if dest != SKIP_DUPLICATE:
                                            on_found(dest, ext_u, fsz, cat)
                                        pos = bstart + min(fsz, n - bstart)
                                        if abs_pos + fsz > next_offset:
                                            next_offset = ((abs_pos + fsz + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE
                                        continue
                                    on_broken()
                            pos = sig_idx + 8
                            continue

                        if sig_kind == "mkv":
                            abs_pos = block_offset + sig_idx
                            res = carve_ebml_mkv_webm(
                                f, abs_pos, out_path_fn, app.stop_flag, check_space,
                                seen_fingerprints, mem_buf=chunk, mem_off=sig_idx,
                            )
                            if res:
                                dest, cat, ext_u, fsz = res
                                if dest != SKIP_DUPLICATE:
                                    on_found(dest, ext_u, fsz, cat)
                                pos = sig_idx + min(fsz, n - sig_idx)
                                if abs_pos + fsz > next_offset:
                                    next_offset = ((abs_pos + fsz + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE
                                continue
                            pos = sig_idx + 4
                            continue

                        if sig_kind == "riff":
                            if sig_idx + 12 <= n and chunk[sig_idx + 8 : sig_idx + 12] in (b"AVI ", b"WAVE", b"WEBP"):
                                abs_pos = block_offset + sig_idx
                                res = carve_riff_media(
                                    f, abs_pos, out_path_fn, app.stop_flag, check_space,
                                    seen_fingerprints, want_cats=want_cats, mem_buf=chunk, mem_off=sig_idx,
                                )
                                if res:
                                    dest, cat, ext_u, fsz = res
                                    if dest != SKIP_DUPLICATE:
                                        on_found(dest, ext_u, fsz, cat)
                                    pos = sig_idx + min(fsz, n - sig_idx)
                                    if abs_pos + fsz > next_offset:
                                        next_offset = ((abs_pos + fsz + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE
                                    continue
                            pos = sig_idx + 4
                            continue

                        if sig_kind == "jpg":
                            abs_pos = block_offset + sig_idx
                            res = parse_strict_jpeg_buffer(chunk, sig_idx)
                            if res == "NEED_MORE":
                                try:
                                    f.seek(abs_pos)
                                    big_buf = f.read(4 * 1024 * 1024)
                                    res = parse_strict_jpeg_buffer(big_buf, 0)
                                    if res == "NEED_MORE" and len(big_buf) == 4 * 1024 * 1024:
                                        big_buf += f.read(MAX_PHOTO_SIZE - len(big_buf))
                                        res = parse_strict_jpeg_buffer(big_buf, 0)
                                except OSError:
                                    res = None
                            if res and res != "NEED_MORE":
                                end_len, payload, date_dir = res
                                fp = hashlib.md5(payload[:65536] + str(len(payload)).encode("ascii")).hexdigest()
                                if fp not in seen_fingerprints and check_space(len(payload)):
                                    top_f, sub_f, bucket = classify_smart(
                                        "Фото", "", "jpg", "", payload[:65536], date_dir
                                    )
                                    saved_path = app.make_sorted_path(out_dir, top_f, sub_f, "jpg")
                                    with open_new_binary_nofollow(saved_path) as wf:
                                        wf.write(payload)
                                    seen_fingerprints.add(fp)
                                    app.record_found(out_dir, saved_path, "JPG", len(payload), bucket)
                                pos = sig_idx + min(end_len, n - sig_idx)
                                if abs_pos + end_len > next_offset:
                                    next_offset = ((abs_pos + end_len + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE
                            else:
                                if save_partials:
                                    # Extract preview directly from in-RAM `chunk` (ZERO 2 MB disk re-seek!)
                                    probe_slice = chunk[sig_idx : min(n, sig_idx + 2 * 1024 * 1024)]
                                    emb = extract_embedded_jpeg_preview(probe_slice, is_jpeg_source=True)
                                    if emb:
                                        fp_e = hashlib.md5(emb).hexdigest()
                                        if fp_e not in seen_fingerprints and check_space(len(emb)):
                                            saved_path = app.make_sorted_path(
                                                out_dir, "Превью и кэш", "Превью_из_битых", "jpg"
                                            )
                                            with open_new_binary_nofollow(saved_path) as wf:
                                                wf.write(emb)
                                            seen_fingerprints.add(fp_e)
                                            app.record_found(out_dir, saved_path, "JPG (Превью)", len(emb), "Картинки")
                                on_broken()
                                pos = sig_idx + 3
                            continue

                        if sig_kind == "png":
                            abs_pos = block_offset + sig_idx
                            res = parse_strict_png_buffer(chunk, sig_idx)
                            if res == "NEED_MORE":
                                try:
                                    f.seek(abs_pos)
                                    big_buf = f.read(4 * 1024 * 1024)
                                    res = parse_strict_png_buffer(big_buf, 0)
                                    if res == "NEED_MORE" and len(big_buf) == 4 * 1024 * 1024:
                                        big_buf += f.read(MAX_PHOTO_SIZE - len(big_buf))
                                        res = parse_strict_png_buffer(big_buf, 0)
                                except OSError:
                                    res = None
                            if res and res != "NEED_MORE":
                                end_len, payload = res
                                fp = hashlib.md5(payload[:65536] + str(len(payload)).encode("ascii")).hexdigest()
                                if fp not in seen_fingerprints and check_space(len(payload)):
                                    top_f, sub_f, bucket = classify_smart("Фото", "", "png", "", payload[:65536], "")
                                    saved_path = app.make_sorted_path(out_dir, top_f, sub_f, "png")
                                    with open_new_binary_nofollow(saved_path) as wf:
                                        wf.write(payload)
                                    seen_fingerprints.add(fp)
                                    app.record_found(out_dir, saved_path, "PNG", len(payload), bucket)
                                pos = sig_idx + min(end_len, n - sig_idx)
                                if abs_pos + end_len > next_offset:
                                    next_offset = ((abs_pos + end_len + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE
                            else:
                                pos = sig_idx + 8
                            continue

                        if sig_kind == "pdf":
                            eof_idx = chunk.find(b"%%EOF", sig_idx + 8, min(n, sig_idx + MAX_DOC_SIZE))
                            if eof_idx != -1:
                                # Check if incremental PDF has another %%EOF closely following
                                end_p = eof_idx + 5
                                if end_p + 2 <= n and chunk[end_p : end_p + 2] == b"\r\n":
                                    end_p += 2
                                elif end_p < n and chunk[end_p : end_p + 1] in (b"\n", b"\r"):
                                    end_p += 1
                                payload = chunk[sig_idx:end_p]
                                if 512 <= len(payload) <= MAX_DOC_SIZE:
                                    fp = hashlib.md5(payload[:65536] + str(len(payload)).encode("ascii")).hexdigest()
                                    if fp not in seen_fingerprints and check_space(len(payload)):
                                        saved_path = app.make_sorted_path(out_dir, "Документы", "PDF", "pdf")
                                        with open_new_binary_nofollow(saved_path) as wf:
                                            wf.write(payload)
                                        seen_fingerprints.add(fp)
                                        app.record_found(out_dir, saved_path, "PDF", len(payload), "Документы")
                                    pos = end_p
                                    continue
                            pos = sig_idx + 5
                            continue

                        if sig_kind == "zip":
                            eocd = chunk.find(b"PK\x05\x06", sig_idx + 30, min(n, sig_idx + MAX_DOC_SIZE))
                            if eocd != -1 and eocd + 22 <= n:
                                cmt_len = struct.unpack_from("<H", chunk, eocd + 20)[0]
                                end_z = eocd + 22 + cmt_len
                                if end_z <= n and 64 <= (end_z - sig_idx) <= MAX_DOC_SIZE:
                                    payload = chunk[sig_idx:end_z]
                                    ext_z = detect_office_zip_ext(payload)
                                    if ext_z:
                                        cat_z = "Документы" if ext_z != "zip" else "Архивы"
                                        if cat_z in want_cats:
                                            fp = hashlib.md5(payload[:65536] + str(len(payload)).encode("ascii")).hexdigest()
                                            if fp not in seen_fingerprints and check_space(len(payload)):
                                                sub_z = "Office" if cat_z == "Документы" else ""
                                                saved_path = app.make_sorted_path(out_dir, cat_z, sub_z, ext_z)
                                                with open_new_binary_nofollow(saved_path) as wf:
                                                    wf.write(payload)
                                                seen_fingerprints.add(fp)
                                                app.record_found(out_dir, saved_path, ext_z.upper(), len(payload), cat_z)
                                        pos = end_z
                                        continue
                            pos = sig_idx + 4
                            continue

                        if sig_kind == "7z":
                            if sig_idx + 32 <= n:
                                next_off = struct.unpack_from("<Q", chunk, sig_idx + 12)[0]
                                next_sz = struct.unpack_from("<Q", chunk, sig_idx + 20)[0]
                                end_7z = sig_idx + 32 + next_off + next_sz
                                if 32 < end_7z - sig_idx <= MAX_DOC_SIZE and end_7z <= n:
                                    payload = chunk[sig_idx:end_7z]
                                    fp = hashlib.md5(payload[:65536] + str(len(payload)).encode("ascii")).hexdigest()
                                    if fp not in seen_fingerprints and check_space(len(payload)):
                                        saved_path = app.make_sorted_path(out_dir, "Архивы", "", "7z")
                                        with open_new_binary_nofollow(saved_path) as wf:
                                            wf.write(payload)
                                        seen_fingerprints.add(fp)
                                        app.record_found(out_dir, saved_path, "7Z", len(payload), "Архивы")
                                    pos = end_7z
                                    continue
                            pos = sig_idx + 6
                            continue

                        pos = sig_idx + 4

                    cur_offset = next_offset
                    scanned = cur_offset
                    consec_errors = 0
                    same_offset_errors = 0

                    # Time + byte throttled checkpoint (zero SSD thrashing!)
                    if cur_offset - last_cp_offset >= CHECKPOINT_INTERVAL_BYTES:
                        if cp_writer.maybe_save(lambda: _build_disk_cp(cur_offset)):
                            last_cp_offset = cur_offset

                    # Time-throttled UI progress (~5 Hz max)
                    now = time.monotonic()
                    if now - last_progress_ts >= 0.2:
                        last_progress_ts = now
                        elapsed = max(0.1, now - t0)
                        speed = (cur_offset - base_offset) / elapsed
                        pct = (cur_offset / total_size * 100.0) if total_size > 0 else 50.0
                        eta = format_eta((total_size - cur_offset) / speed) if (total_size > 0 and speed > 0) else "—"
                        bad_info = f" · Битых зон: {bad_sectors_skipped}" if bad_sectors_skipped else ""
                        status_msg = (
                            f"Этап 2/2: {format_size(cur_offset)} / {format_size(total_size)} "
                            f"({format_size(int(speed))}/с · осталось {eta}){bad_info}"
                        )
                        app.post_progress(pct, status_msg)

                except OSError as io_err:
                    consec_errors += 1
                    if cur_offset == last_err_offset:
                        same_offset_errors += 1
                    else:
                        last_err_offset = cur_offset
                        same_offset_errors = 1
                    err_no = getattr(io_err, "errno", 0)
                    win_err = getattr(io_err, "winerror", 0)
                    if same_offset_errors == 1 and cur_read_size > 1024 * 1024:
                        cur_read_size = 1024 * 1024
                        continue
                    if same_offset_errors == 2 and cur_read_size > 65536:
                        cur_read_size = 65536
                        continue

                    bad_sectors_skipped += 1
                    is_disconnect_err = err_no in (6, 19) or win_err in (21, 55, 1167, 433)
                    if consec_errors >= 25:
                        stop_reason = "Носитель перестал отвечать (ошибки чтения / USB) · Прогресс сохранён"
                        break
                    if consec_errors >= 8 or err_no in (5, 6, 19, 22) or win_err in (21, 55, 1117, 1167, 433):
                        skip_step = 32 * 1024 * 1024 if consec_errors < 16 else 128 * 1024 * 1024
                        cur_offset += skip_step
                        if total_size > 0 and cur_offset >= total_size:
                            if is_disconnect_err or consec_errors >= 3:
                                stop_reason = "Носитель отключился до завершения · Прогресс сохранён"
                            else:
                                completed_cleanly = True
                            break
                        cp_writer.maybe_save(lambda: _build_disk_cp(cur_offset), force=True)
                        app.post_progress(
                            (cur_offset / total_size * 100.0) if total_size > 0 else 50.0,
                            f"Битый сектор — пропуск {format_size(skip_step)} ({format_size(cur_offset)})...",
                        )
                        # Attempt gentle handle reopen if device dropped
                        reopened = False
                        for _ in range(3):
                            if app.stop_flag.is_set():
                                break
                            time.sleep(0.8)
                            try:
                                if f is not None:
                                    f.close()
                                    f = None
                                f = SectorAlignedReader(dev, total_size=total_size)
                                f.seek(cur_offset)
                                reopened = True
                                break
                            except OSError:
                                f = None
                                continue
                        if not reopened:
                            stop_reason = "Носитель отключился из-за ошибок чтения · Прогресс сохранён"
                            break
                        cur_read_size = 1024 * 1024
                    else:
                        cur_offset += 1024 * 1024
                        if total_size > 0 and cur_offset >= total_size:
                            completed_cleanly = True
                            break

    except PermissionError:
        stop_reason = "Нет прав доступа к диску — запустите Лазарь от имени администратора (sudo)"
    except Exception as exc:
        stop_reason = f"Ошибка сканирования диска: {exc}"
    finally:
        if f is not None:
            try:
                f.close()
            except Exception:
                pass
        if not completed_cleanly and scanned > start_offset:
            cp_writer.maybe_save(lambda: _build_disk_cp(scanned), force=True)
        elif completed_cleanly:
            from .checkpoint import clear_checkpoint
            clear_checkpoint(out_dir)
        app.write_report(out_dir, dev, scanned, completed_cleanly)
        app.post_finish(scanned, completed_cleanly, stop_reason)
