"""High-speed Linux MTP (GVFS/kio-fuse), local phone backup, and Windows WPD/MTP recovery engines."""

import hashlib
import json
import os
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import urllib.parse

from .carvers import parse_strict_jpeg_buffer
from .checkpoint import ThrottledCheckpoint, clear_checkpoint, load_phone_checkpoint
from .classify import (
    classify_extension,
    classify_smart,
    compute_file_fingerprint,
    date_sub_from_memory,
    is_junk_android_pkg,
    is_messenger_or_gallery_pkg,
    phone_dir_priority,
    scan_existing_recovered,
    strip_trashed_prefix,
)
from .constants import (
    ANDROID_MARKERS,
    ARCHIVE_EXTS,
    AUDIO_EXTS,
    CAMERA_TOP_DIRS,
    DOC_EXTS,
    EXTENSIONLESS_CANDIDATE_EXTS,
    HANDLED_ANDROID_ROOTS,
    HARD_SKIP_DIRS,
    HEIC_BRANDS,
    IMAGE_EXTS,
    MEDIA_DIR_RE,
    MEDIA_TOP_DIRS,
    MESSENGER_TOP_DIRS,
    SKIP_FILE_NAMES,
    VIDEO_EXTS,
)
from .devices import find_linux_mtp_phone_dirs, find_windows_mtp_devices
from .utils import (
    clean_linux_subproc_env,
    force_kill_process,
    format_size,
    open_new_binary_nofollow,
    win_keep_awake,
    win_soft_reset_wpd_device,
)
from .wpd import (
    dismiss_win_mtp_error_popups,
    set_wpd_last_error,
    spawn_windows_mtp_powershell,
    spawn_wpd_worker_process,
)

_RE_GIO_MTIME = re.compile(r"time::modified=(\d+)")


def _copy_via_gio_watched(
    app,
    src_path: str,
    tmp_dest: str,
    fname: str,
    fsize: int,
    gio_ctx: dict,
    progress_cb=None,
    stall_zero_sec: float = 22.0,
    stall_grow_sec: float = 40.0,
) -> tuple:
    """Copy a file via Linux `gio copy` with instant completion wake, stall watchdog & pause.

    Fixes v8.0.7 Linux bottlenecks:
      - Uses proc.wait(timeout=0.25) instead of 80ms dead polling sleep
      - Enforces stall watchdog so a wedged gvfsd-mtp never hangs forever
      - Supports Pause via SIGSTOP/SIGCONT on Linux
    Returns (ok: bool, actual_size: int, reason: str).
    """
    proc = None
    t0 = time.monotonic()
    last_cb = t0
    last_growth_ts = t0
    last_bytes = 0
    is_paused_child = False

    def _kill_and_clean():
        nonlocal is_paused_child
        if proc is not None:
            if is_paused_child and hasattr(signal, "SIGCONT"):
                try:
                    proc.send_signal(signal.SIGCONT)
                except Exception:
                    pass
                is_paused_child = False
            force_kill_process(proc)
        try:
            if os.path.exists(tmp_dest):
                os.remove(tmp_dest)
        except OSError:
            pass

    try:
        proc = subprocess.Popen(
            [gio_ctx["bin"], "copy", "--", src_path, tmp_dest],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=gio_ctx.get("env"),
        )
        while True:
            if app.stop_flag.is_set():
                _kill_and_clean()
                return False, 0, "stopped"

            # Pause support on Linux via SIGSTOP / SIGCONT
            if app.pause_event.is_set():
                if not is_paused_child and hasattr(signal, "SIGSTOP"):
                    try:
                        proc.send_signal(signal.SIGSTOP)
                        is_paused_child = True
                    except Exception:
                        pass
                while app.pause_event.is_set() and not app.stop_flag.is_set():
                    time.sleep(0.2)
                if app.stop_flag.is_set():
                    _kill_and_clean()
                    return False, 0, "stopped"
                if is_paused_child and hasattr(signal, "SIGCONT"):
                    try:
                        proc.send_signal(signal.SIGCONT)
                        is_paused_child = False
                    except Exception:
                        pass
                last_growth_ts = time.monotonic()

            try:
                rc = proc.wait(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                now_t = time.monotonic()
                done_b = 0
                try:
                    if os.path.exists(tmp_dest):
                        done_b = os.path.getsize(tmp_dest)
                except OSError:
                    done_b = 0

                if done_b > last_bytes:
                    last_bytes = done_b
                    last_growth_ts = now_t

                stall_limit = stall_zero_sec if last_bytes == 0 else stall_grow_sec
                if (now_t - last_growth_ts) >= stall_limit:
                    _kill_and_clean()
                    return False, 0, "gio_stall"

                if progress_cb is not None and (now_t - last_cb) >= 0.30:
                    last_cb = now_t
                    elapsed = max(0.05, now_t - t0)
                    progress_cb(fname, done_b, fsize, done_b / elapsed)

        if rc == 0 and os.path.isfile(tmp_dest):
            actual_sz = os.path.getsize(tmp_dest)
            if actual_sz >= 2048:
                return True, actual_sz, ""
        _kill_and_clean()
        return False, 0, f"gio_rc_{rc}"
    except Exception as exc:
        _kill_and_clean()
        return False, 0, str(exc)[:100]


def _is_contained_in(base_dir: str, candidate: str) -> bool:
    """Return True iff candidate is a non-symlink path strictly inside base_dir."""
    if not base_dir or not candidate:
        return False
    try:
        if os.path.islink(candidate):
            return False
        base_real = os.path.realpath(base_dir)
        cand_real = os.path.realpath(candidate)
        return cand_real != base_real and os.path.commonpath([base_real, cand_real]) == base_real
    except (OSError, ValueError):
        return False


def _read_jsonl_complete_lines(path: str, pos: int):
    """Read only newline-terminated UTF-8 lines from `path` starting at byte offset `pos`.

    Prevents torn JSONL lines and split multi-byte UTF-8 Cyrillic characters across reads.
    """
    try:
        with open(path, "rb") as ef:
            ef.seek(pos)
            raw = ef.read()
    except OSError:
        return pos, []
    if not raw:
        return pos, []
    last_nl = raw.rfind(b"\n")
    if last_nl == -1:
        return pos, []
    complete = raw[: last_nl + 1]
    new_pos = pos + len(complete)
    lines = [
        ln.strip()
        for ln in complete.decode("utf-8", errors="replace").splitlines()
        if ln.strip()
    ]
    return new_pos, lines


def extract_thumbdata_jpegs(app, thumb_path: str, out_dir: str, seen: set, gio_ctx=None, pre_size=None, io_state=None) -> int:
    """Extract intact JPEGs from Android `.thumbdata*` cache containers.

    Fixes v8.0.7 & v8.2.1 issues:
      - On Linux GVFS MTP, ALWAYS stages via pure D-Bus `gio copy` (never touches FUSE stat/open!)
      - Fixes chunk-overlap bug where short reads wiped overlap & re-hashed JPEGs
      - Respects pause_event & stop_flag and never follows symlinks on output write
    """
    extracted_bytes = 0
    local_tmp = ""
    read_path = thumb_path
    is_gvfs_src = bool(gio_ctx is not None and gio_ctx.get("bin") and "/gvfs/" in thumb_path.lower())

    try:
        src_sz = pre_size if pre_size is not None else 0
        if not is_gvfs_src and src_sz <= 0:
            try:
                st = os.lstat(thumb_path)
                if not stat.S_ISREG(st.st_mode):
                    return 0
                src_sz = st.st_size
            except OSError:
                if io_state is not None:
                    io_state["err"] = True
                return 0

        # On GVFS MTP, ALWAYS stage .thumbdata locally via D-Bus `gio copy` (never fall back to FUSE!)
        if is_gvfs_src:
            if not gio_ctx.get("enabled"):
                if io_state is not None:
                    io_state["err"] = True
                return 0
            if src_sz > 0 and not app.check_dest_free_space(out_dir, src_sz):
                app.stop_flag.set()
                if io_state is not None:
                    io_state["stopped"] = True
                return 0
            gio_ctx["seq"] = gio_ctx.get("seq", 0) + 1
            local_tmp = os.path.join(out_dir, f"._lazarus_thumb_{os.getpid()}_{gio_ctx['seq']}.bin")
            ok, _, g_err = _copy_via_gio_watched(
                app, thumb_path, local_tmp, os.path.basename(thumb_path), src_sz, gio_ctx
            )
            if not ok or not os.path.isfile(local_tmp):
                if io_state is not None:
                    if g_err == "stopped":
                        io_state["stopped"] = True
                    else:
                        io_state["err"] = True
                return 0
            read_path = local_tmp

        with open(read_path, "rb") as tf:
            chunk_sz = 8 * 1024 * 1024
            max_overlap = 512 * 1024
            overlap = b""
            while not app.stop_flag.is_set():
                while app.pause_event.is_set() and not app.stop_flag.is_set():
                    time.sleep(0.2)
                if app.stop_flag.is_set():
                    break
                block = tf.read(chunk_sz)
                if not block:
                    break
                buf = overlap + block
                buf_len = len(buf)
                pos = 0
                tail_start = max(0, buf_len - max_overlap)

                while pos < buf_len and not app.stop_flag.is_set():
                    idx = buf.find(b"\xff\xd8\xff", pos)
                    if idx == -1:
                        break
                    res = parse_strict_jpeg_buffer(buf, idx, min_bytes=3072, min_dim=64)
                    if res == "NEED_MORE":
                        # Keep remainder from idx for next chunk!
                        tail_start = idx
                        break
                    if res:
                        end_len, payload, _ = res
                        fp = hashlib.md5(payload).hexdigest()
                        if fp not in seen and app.check_dest_free_space(out_dir, len(payload)):
                            dest = app.make_sorted_path(out_dir, "Превью и кэш", "Кэш_телефона", "jpg")
                            with open_new_binary_nofollow(dest) as wf:
                                wf.write(payload)
                            seen.add(fp)
                            extracted_bytes += len(payload)
                            app.record_found(out_dir, dest, "JPG (Кэш)", len(payload), "Картинки")
                        pos = idx + max(end_len, 3)
                    else:
                        pos = idx + 3

                overlap = buf[max(pos, tail_start) :]
                if len(overlap) > max_overlap:
                    overlap = overlap[-max_overlap:]
    except OSError:
        if io_state is not None:
            io_state["err"] = True
    finally:
        if local_tmp:
            try:
                if os.path.exists(local_tmp):
                    os.remove(local_tmp)
            except OSError:
                pass
    return extracted_bytes


def process_phone_file(
    app,
    fpath: str,
    fname: str,
    out_dir: str,
    want_cats: set,
    seen: set,
    move_file: bool = False,
    rel_path: str = "",
    pre_size=None,
    pre_mtime=None,
    gio_ctx=None,
    progress_cb=None,
    io_state=None,
) -> int:
    """Process one file from a phone/backup/trash source with zero wasted MTP reads.

    Fixes v8.0.7 bottlenecks & bugs:
      - Rejects unwanted categories & tiny files BEFORE opening or spawning `gio copy`
      - Reads only 512 bytes first for extensionless files to check magic bytes
      - `seen.add(fp)` happens ONLY AFTER successful disk write (no poisoned skips)
      - Watched `gio copy` with instant wake + stall watchdog + NO double-hang fallback
    """
    # Never follow symlinks when scanning untrusted drives or running elevated
    # IMPORTANT: NEVER call os.path.islink() / os.stat() on Linux GVFS MTP mounts
    # because FUSE lstat() blocks indefinitely in kernel `fuse_chan_send` when MTP wedges!
    is_gvfs_src = bool(gio_ctx is not None and gio_ctx.get("bin") and "/gvfs/" in fpath.lower())
    fsize = pre_size
    if not is_gvfs_src:
        try:
            st = os.lstat(fpath)
            if not stat.S_ISREG(st.st_mode):
                return 0
            if fsize is None:
                fsize = st.st_size
            if pre_mtime is None:
                pre_mtime = st.st_mtime
        except OSError:
            if io_state is not None:
                io_state["err"] = True
            return 0
    elif fsize is None:
        if io_state is not None:
            io_state["err"] = True
        return 0

    low_name = fname.lower()
    if "thumbdata" in low_name and "Фото" in want_cats and fsize >= 4096:
        return extract_thumbdata_jpegs(app, fpath, out_dir, seen, gio_ctx=gio_ctx, pre_size=fsize, io_state=io_state)

    is_trashed = low_name.startswith(".trashed-")
    if fsize < (2048 if is_trashed else 4096):
        return 0

    ext = os.path.splitext(low_name)[1]
    cat, _ = classify_extension(ext)

    # Reject known non-selected extensions BEFORE opening over slow MTP!
    if ext and cat and cat not in want_cats:
        return 0
    if ext and not cat and not is_trashed:
        # Known non-media extension (.json, .db, .xml, .so, etc.) -> skip without reading!
        return 0

    # Pure D-Bus `gio copy` path for ALL files on Linux GVFS MTP (NEVER touch FUSE open()!)
    # Eliminates kernel `fuse_chan_send` permanent worker hangs on Huawei/Android MTP.
    if (
        (not move_file)
        and is_gvfs_src
        and gio_ctx.get("enabled")
    ):
        # For extensionless cache files on GVFS, skip huge unknown blobs > 30 MB
        if (not ext) and fsize > 30 * 1024 * 1024:
            return 0
        if not app.check_dest_free_space(out_dir, fsize):
            app.stop_flag.set()
            if io_state is not None:
                io_state["stopped"] = True
            return 0
        gio_ctx["seq"] = gio_ctx.get("seq", 0) + 1
        tmp_ext = ext if ext else ".tmp"
        tmp_dest = os.path.join(out_dir, f"._lazarus_tmp_{os.getpid()}_{gio_ctx['seq']}{tmp_ext}")
        ok, actual_sz, g_err = _copy_via_gio_watched(
            app, fpath, tmp_dest, fname, fsize, gio_ctx, progress_cb=progress_cb
        )
        if ok:
            gio_ctx["ok"] = gio_ctx.get("ok", 0) + 1
            gio_ctx["consec_fail"] = 0
            return process_phone_file(
                app,
                tmp_dest,
                fname,
                out_dir,
                want_cats,
                seen,
                move_file=True,
                rel_path=rel_path,
                pre_size=actual_sz,
                pre_mtime=pre_mtime,
                gio_ctx=None,
                progress_cb=None,
                io_state=io_state,
            )
        else:
            if g_err == "stopped":
                if io_state is not None:
                    io_state["stopped"] = True
                return 0
            gio_ctx["consec_fail"] = gio_ctx.get("consec_fail", 0) + 1
            # Mark I/O error & NEVER fall through to blocking FUSE open()!
            if io_state is not None:
                io_state["err"] = True
            return 0

    # If GVFS mount is disabled/broken, never fall through to blocking FUSE open()
    if is_gvfs_src:
        if io_state is not None:
            io_state["err"] = True
        return 0

    def _cleanup_moved_tmp():
        if move_file:
            try:
                if os.path.exists(fpath):
                    os.remove(fpath)
            except OSError:
                pass

    # Direct POSIX / local / kio-fuse / staged-tmp path
    tf = None
    try:
        tf = open(fpath, "rb")
        if not cat:
            # Extensionless file: read ONLY 512 bytes first to check magic!
            magic = tf.read(512)
            if magic.startswith(b"\xff\xd8\xff"):
                ext, cat = ".jpg", "Фото"
            elif magic.startswith(b"\x89PNG\r\n\x1a\n"):
                ext, cat = ".png", "Фото"
            elif len(magic) >= 12 and magic[0:4] == b"RIFF" and magic[8:12] == b"WEBP":
                ext, cat = ".webp", "Фото"
            elif len(magic) >= 12 and magic[4:8] == b"ftyp":
                brand = magic[8:12]
                ext, cat = (".heic", "Фото") if brand in HEIC_BRANDS else (".mp4", "Видео")
            elif magic.startswith(b"%PDF-"):
                ext, cat = ".pdf", "Документы"
            elif magic.startswith(b"\x1a\x45\xdf\xa3"):
                ext, cat = ".mkv", "Видео"
            if not cat or cat not in want_cats:
                tf.close()
                tf = None
                _cleanup_moved_tmp()
                return 0
            rest_head = tf.read(65536 - len(magic))
            sample = magic + rest_head
        else:
            sample = tf.read(65536)
    except OSError:
        if io_state is not None:
            io_state["err"] = True
        return 0
    finally:
        if tf is not None and (not cat or cat not in want_cats):
            try:
                tf.close()
            except OSError:
                pass

    try:
        fp = compute_file_fingerprint(sample, fsize)
        if fp in seen:
            if tf is not None:
                try:
                    tf.close()
                except OSError:
                    pass
                tf = None
            _cleanup_moved_tmp()
            return fsize

        if not app.check_dest_free_space(out_dir, fsize):
            app.stop_flag.set()
            if io_state is not None:
                io_state["stopped"] = True
            if tf is not None:
                try:
                    tf.close()
                except OSError:
                    pass
                tf = None
            _cleanup_moved_tmp()
            return 0

        date_sub = date_sub_from_memory(sample, ext, pre_mtime=pre_mtime, fpath=fpath)
        top_folder, sub_folder, metric_bucket = classify_smart(
            cat,
            orig_name=fname,
            ext=ext.lstrip("."),
            rel_path=rel_path,
            head=sample,
            date_sub=date_sub,
            is_thumb=False,
        )
        clean_name = strip_trashed_prefix(fname)
        dest = app.make_sorted_path(out_dir, top_folder, sub_folder, ext.lstrip("."), clean_name)

        if move_file:
            tf.close()
            tf = None
            try:
                os.replace(fpath, dest)
            except OSError:
                shutil.move(fpath, dest)
            seen.add(fp)
            if pre_mtime is not None:
                try:
                    os.utime(dest, (pre_mtime, pre_mtime))
                except OSError:
                    pass
            app.record_found(out_dir, dest, ext.lstrip(".").upper(), fsize, metric_bucket)
            return fsize

        t0 = time.monotonic()
        last_cb = t0
        written = 0
        try:
            with open_new_binary_nofollow(dest) as wf:
                wf.write(sample)
                written += len(sample)
                while not app.stop_flag.is_set():
                    while app.pause_event.is_set() and not app.stop_flag.is_set():
                        time.sleep(0.2)
                    if app.stop_flag.is_set():
                        break
                    chunk = tf.read(2 * 1024 * 1024)
                    if not chunk:
                        break
                    wf.write(chunk)
                    written += len(chunk)
                    if progress_cb is not None and fsize >= 2 * 1024 * 1024:
                        now_t = time.monotonic()
                        if (now_t - last_cb) >= 0.30:
                            last_cb = now_t
                            progress_cb(fname, written, fsize, written / max(0.05, now_t - t0))
        except OSError:
            try:
                if os.path.exists(dest):
                    os.remove(dest)
            except OSError:
                pass
            if io_state is not None:
                io_state["err"] = True
            return 0

        if app.stop_flag.is_set() and written < fsize:
            try:
                if os.path.exists(dest):
                    os.remove(dest)
            except OSError:
                pass
            if io_state is not None:
                io_state["stopped"] = True
            return 0

        # Add to seen ONLY AFTER file is completely & cleanly written!
        seen.add(fp)
        if pre_mtime is not None:
            try:
                os.utime(dest, (pre_mtime, pre_mtime))
            except OSError:
                pass
        app.record_found(out_dir, dest, ext.lstrip(".").upper(), written or fsize, metric_bucket)
        return written or fsize
    except OSError:
        if io_state is not None:
            io_state["err"] = True
        return 0
    finally:
        if tf is not None:
            try:
                tf.close()
            except OSError:
                pass


def _allowed_exts_for_cats(want_cats: set) -> set:
    allowed = set()
    if "Фото" in want_cats:
        allowed |= IMAGE_EXTS
    if "Видео" in want_cats:
        allowed |= VIDEO_EXTS
    if "Документы" in want_cats:
        allowed |= DOC_EXTS
    if "Архивы" in want_cats:
        allowed |= ARCHIVE_EXTS
    if "Аудио" in want_cats:
        allowed |= AUDIO_EXTS
    return allowed


def _parse_gio_list_output(stdout: str, cur_path: str, rel_for_filter: str, allowed_exts: set, filter_files: bool):
    """Parse `gio list -h -l -a standard::name,standard::type,standard::size,time::modified`."""
    dirs_out = []
    files_out = []
    for line in stdout.splitlines():
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        nm = parts[0]
        if not nm or nm in (".", "..") or "/" in nm or "\\" in nm or "\x00" in nm:
            continue
        ftype = parts[2].strip()
        full_p = os.path.join(cur_path, nm)
        if ftype == "(directory)":
            dirs_out.append((nm, full_p))
            continue
        if ftype != "(regular)":
            continue
        if not filter_files:
            files_out.append((nm, full_p, None, None, False))
            continue
        low = nm.lower()
        if low in SKIP_FILE_NAMES:
            continue
        ext = os.path.splitext(low)[1]
        is_spec = ("thumbdata" in low) or low.startswith(".trashed-")
        want = is_spec or (bool(ext) and ext in allowed_exts) or ((not ext) and bool(MEDIA_DIR_RE.search(rel_for_filter)))
        if not want:
            continue
        sz_est = int(parts[1]) if parts[1].isdigit() else None
        if sz_est is not None and sz_est < 2048 and not is_spec:
            continue
        mt_est = None
        if len(parts) >= 4:
            m = _RE_GIO_MTIME.search(parts[3])
            if m:
                mt_est = float(m.group(1))
        files_out.append((nm, full_p, sz_est, mt_est, is_spec))
    return dirs_out, files_out


def run_phone_worker(app, src: dict, out_dir: str, want_cats: set, resume_cp=None, zones_snap=None):
    """Blazing-fast Linux MTP (GVFS / kio-fuse) and local Android/iPhone backup worker."""
    phone_dir = src["device"]
    scanned = 0
    completed_cleanly = False
    stop_reason = ""
    seen = set()

    # Load previous progress (Linux MTP now has full checkpointing!)
    done_dirs = set()
    done_files = set()
    blocked_items = set()
    if isinstance(resume_cp, dict):
        done_dirs = {str(x).lower() for x in (resume_cp.get("done_dirs") or []) if x}
        done_files = {str(x).lower() for x in (resume_cp.get("done_files") or []) if x}
        blocked_items = {str(x).lower() for x in (resume_cp.get("blocked_items") or []) if x}
        seen |= {str(x) for x in (resume_cp.get("seen_fps") or []) if x}

    cp_writer = ThrottledCheckpoint(out_dir, min_interval_sec=6.0, min_updates=25)

    def _build_phone_cp():
        counts_snap, found_snap, rec_bytes_snap, seq_snap = app.get_metrics_snapshot()
        if not done_dirs and not done_files and not blocked_items and found_snap == 0:
            return None
        return {
            "kind": "phone_mtp",
            "device": phone_dir,
            "done_dirs": list(done_dirs),
            "done_files": list(done_files),
            "blocked_items": list(blocked_items),
            "seen_fps": list(seen),
            "counts": counts_snap,
            "found_count": found_snap,
            "recovered_bytes": rec_bytes_snap,
            "file_seq": seq_snap,
            "scanned": scanned,
        }

    # Fast pre-index of already-recovered files (respects stop_flag!)
    existing_rows = []
    existing_ns, existing_counts, existing_count, existing_bytes = scan_existing_recovered(
        out_dir, stop_evt=app.stop_flag, rows_out=existing_rows
    )
    if existing_count > 0:
        app.seed_existing_metrics(existing_counts, existing_count, existing_bytes, existing_rows)

    try:
        manifest_db = os.path.join(phone_dir, "Manifest.db")
        if os.path.isfile(manifest_db):
            # Local offline iPhone backup (Manifest.db)
            app.post_progress(5.0, "Чтение локальной копии iPhone (Manifest.db)...")
            quoted_db = urllib.parse.quote(manifest_db, safe="/:\\")
            conn = sqlite3.connect(f"file:{quoted_db}?mode=ro", uri=True)
            try:
                rows = conn.execute("SELECT fileID, domain, relativePath FROM Files WHERE flags = 1").fetchall()
            finally:
                conn.close()
            total = max(1, len(rows))
            phone_real = os.path.realpath(phone_dir)
            for idx, (fid, domain, rel) in enumerate(rows):
                if app.stop_flag.is_set():
                    break
                while app.pause_event.is_set() and not app.stop_flag.is_set():
                    time.sleep(0.2)
                if not fid or not rel:
                    continue
                fid_s = str(fid).strip()
                if not re.fullmatch(r"[0-9a-fA-F]{40}", fid_s):
                    continue
                blob = os.path.join(phone_dir, fid_s[:2], fid_s)
                if not _is_contained_in(phone_real, blob) or not os.path.isfile(blob):
                    continue
                fname = os.path.basename(str(rel).replace("\\", "/"))
                if not fname:
                    continue
                try:
                    b_sz = os.path.getsize(blob)
                except OSError:
                    continue
                clean_low = strip_trashed_prefix(fname.lower())
                if (clean_low, b_sz) in existing_ns:
                    continue
                rel_dir = f"{domain}/{os.path.dirname(rel)}" if domain else os.path.dirname(rel)
                got_b = process_phone_file(app, blob, fname, out_dir, want_cats, seen, move_file=False, rel_path=rel_dir, pre_size=b_sz)
                scanned += got_b
                if got_b > 0:
                    existing_ns.add((clean_low, got_b))
                if idx % 120 == 0:
                    _, f_cnt, _, _ = app.get_metrics_snapshot()
                    app.post_progress(
                        5.0 + (idx / total) * 90.0,
                        f"Копия iPhone: {idx}/{total} · найдено: {f_cnt}",
                    )
            completed_cleanly = not app.stop_flag.is_set()
        else:
            allowed_exts = _allowed_exts_for_cats(want_cats)
            zones = dict(zones_snap) if isinstance(zones_snap, dict) else app.get_phone_zones()
            is_mtp_mount = any(
                tok in phone_dir.lower() for tok in ("/gvfs/", "mtp:", "gphoto2:", "kio-fuse-")
            )
            is_gvfs_mtp = sys.platform.startswith("linux") and ("/gvfs/" in phone_dir.lower())
            gio_bin = shutil.which("gio") if sys.platform.startswith("linux") else None
            clean_linux_env = clean_linux_subproc_env() if sys.platform.startswith("linux") else None
            gio_ctx = None
            if is_gvfs_mtp and gio_bin:
                gio_ctx = {
                    "enabled": True,
                    "bin": gio_bin,
                    "env": clean_linux_env,
                    "ok": 0,
                    "consec_fail": 0,
                    "seq": 0,
                }

            dirs_done = 0
            stage_dirs_done = 0
            cur_dir_frac = 0.0
            files_checked = 0
            last_ui_ts = 0.0
            stage_base_pct = 3.0
            stage_span_pct = 90.0
            disconnected = False
            consecutive_io_errors = 0

            def _calc_pct() -> float:
                eff_dirs = stage_dirs_done + cur_dir_frac
                return min(96.0, stage_base_pct + stage_span_pct * (1.0 - 1.0 / (1.0 + eff_dirs / 14.0)))

            def _post_live(rel_label: str, force: bool = False):
                nonlocal last_ui_ts
                now = time.monotonic()
                if (not force) and (now - last_ui_ts) < 0.20:
                    return
                last_ui_ts = now
                short_rel = rel_label if len(rel_label) <= 42 else ("..." + rel_label[-39:])
                _, f_cnt, r_bytes, _ = app.get_metrics_snapshot()
                msg = (
                    f"Телефон: {short_rel} · Проверено: {files_checked} · "
                    f"Сохранено: {f_cnt} ({format_size(r_bytes)})"
                )
                app.post_progress(_calc_pct(), msg)

            def _post_file_progress(fname_cur: str, done_b: int, total_b: int, speed_bps: float):
                nonlocal last_ui_ts
                last_ui_ts = time.monotonic()
                short_fn = fname_cur if len(fname_cur) <= 28 else (fname_cur[:18] + "..." + fname_cur[-7:])
                spd_mb = speed_bps / (1024 * 1024)
                spd_txt = f"{spd_mb:.1f} МБ/с" if spd_mb >= 0.1 else f"{speed_bps / 1024:.0f} КБ/с"
                _, f_cnt, r_bytes, _ = app.get_metrics_snapshot()
                msg = (
                    f"Копирование: {short_fn} · {format_size(done_b)} / {format_size(total_b)} ({spd_txt}) · "
                    f"Всего: {f_cnt} ({format_size(r_bytes)})"
                )
                app.post_progress(_calc_pct(), msg)

            def _is_mount_present_nonblocking() -> bool:
                """Check if MTP mountpoint still exists WITHOUT calling stat() on FUSE!"""
                if is_gvfs_mtp:
                    try:
                        parent = os.path.dirname(phone_dir)
                        base = os.path.basename(phone_dir)
                        return bool(base and parent and base in os.listdir(parent))
                    except OSError:
                        return False
                return os.path.exists(phone_dir)

            def _gentle_mount_gvfs_mtp(reset_stale: bool = False) -> bool:
                """Mount (or softly reset when wedged) Linux GVFS MTP URI via `gio mount`."""
                if not (sys.platform.startswith("linux") and gio_bin):
                    return False
                try:
                    res = subprocess.run(
                        [gio_bin, "mount", "-li"],
                        capture_output=True, text=True, encoding="utf-8", errors="replace",
                        timeout=4, env=clean_linux_env,
                    )
                    uris = list(dict.fromkeys(u.rstrip(",);") for u in re.findall(r"mtp://[^\s'\"]+", res.stdout or "")))
                    if not uris:
                        return False
                    for uri in uris:
                        if app.stop_flag.is_set():
                            return False
                        if reset_stale:
                            try:
                                subprocess.run(
                                    [gio_bin, "mount", "-u", "-f", uri],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=4, env=clean_linux_env,
                                )
                            except Exception:
                                pass
                            for _ in range(5):
                                if app.stop_flag.is_set():
                                    return False
                                time.sleep(0.25)
                        try:
                            subprocess.run(
                                [gio_bin, "mount", uri],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=6, env=clean_linux_env,
                            )
                        except Exception:
                            pass
                    return True
                except Exception:
                    return False

            def _list_dir_once(cur_path: str, rel_for_filter: str, filter_files: bool = True, track_disconnect: bool = True):
                """Ultra-fast, hang-proof directory listing:
                1) On Linux GVFS MTP, uses ONLY D-Bus `gio list -h -l` with stop-aware timeout
                   (NEVER falls back to blocking FUSE `os.scandir()` -> zero `fuse_chan_send` hangs!).
                2) For local / kio-fuse folders, uses `os.scandir` with live progress updates.
                """
                nonlocal consecutive_io_errors, disconnected

                if is_gvfs_mtp and gio_bin and "/gvfs/" in cur_path.lower():
                    proc = None
                    try:
                        proc = subprocess.Popen(
                            [
                                gio_bin, "list", "-h", "-l",
                                "-a", "standard::name,standard::type,standard::size,time::modified",
                                "--", cur_path,
                            ],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            env=clean_linux_env,
                        )
                        t0 = time.monotonic()
                        last_list_ui = t0
                        out_chunks = []
                        while True:
                            if app.stop_flag.is_set():
                                force_kill_process(proc)
                                return [], [], InterruptedError("stopped")
                            try:
                                stdout_txt, _ = proc.communicate(timeout=0.35)
                                out_chunks.append(stdout_txt or "")
                                break
                            except subprocess.TimeoutExpired:
                                now_l = time.monotonic()
                                elapsed_l = now_l - t0
                                if (now_l - last_list_ui) >= 1.5 and elapsed_l >= 2.0:
                                    last_list_ui = now_l
                                    lbl = rel_for_filter or os.path.basename(cur_path) or "Телефон"
                                    _post_live(f"Чтение папки: {lbl} ({int(elapsed_l)} с)", force=True)
                                if elapsed_l >= 60.0:
                                    force_kill_process(proc)
                                    if track_disconnect:
                                        consecutive_io_errors += 1
                                        if consecutive_io_errors >= 3:
                                            disconnected = True
                                    return [], [], TimeoutError("gio list timeout")
                        if proc.returncode == 0:
                            dirs_out, files_out = _parse_gio_list_output(
                                "".join(out_chunks), cur_path, rel_for_filter, allowed_exts, filter_files
                            )
                            if track_disconnect:
                                consecutive_io_errors = 0
                            return dirs_out, files_out, None
                        # NEVER fall through to FUSE os.scandir() when GVFS gio list fails!
                        if track_disconnect:
                            consecutive_io_errors += 1
                            if consecutive_io_errors >= 3 or not _is_mount_present_nonblocking():
                                disconnected = True
                        return [], [], OSError(f"gio list failed rc={proc.returncode}")
                    except OSError as exc:
                        if proc is not None:
                            force_kill_process(proc)
                        if track_disconnect:
                            consecutive_io_errors += 1
                            if consecutive_io_errors >= 3 or not _is_mount_present_nonblocking():
                                disconnected = True
                        return [], [], exc

                # Standard / fallback path: os.scandir with live progress every 40 entries
                last_err = None
                for attempt in range(2):
                    dirs_out = []
                    files_out = []
                    seen_in_dir = 0
                    try:
                        with os.scandir(cur_path) as it:
                            for entry in it:
                                if app.stop_flag.is_set():
                                    break
                                seen_in_dir += 1
                                if seen_in_dir % 40 == 0:
                                    _post_live(f"Чтение папки: {rel_for_filter or os.path.basename(cur_path)} ({seen_in_dir})")
                                nm = entry.name
                                if not nm:
                                    continue
                                try:
                                    is_d = entry.is_dir(follow_symlinks=False)
                                except OSError:
                                    continue
                                if is_d:
                                    dirs_out.append((nm, entry.path))
                                    continue
                                if not filter_files:
                                    files_out.append((nm, entry.path, None, None, False))
                                    continue
                                low = nm.lower()
                                if low in SKIP_FILE_NAMES:
                                    continue
                                ext = os.path.splitext(low)[1]
                                is_spec = ("thumbdata" in low) or low.startswith(".trashed-")
                                want = (
                                    is_spec
                                    or (bool(ext) and ext in allowed_exts)
                                    or ((not ext) and bool(MEDIA_DIR_RE.search(rel_for_filter)))
                                )
                                if not want:
                                    continue
                                sz_est = None
                                mt_est = None
                                try:
                                    st_e = entry.stat(follow_symlinks=False)
                                    sz_est = st_e.st_size
                                    mt_est = st_e.st_mtime
                                except OSError:
                                    pass
                                if sz_est is not None and sz_est < 2048 and not is_spec:
                                    continue
                                files_out.append((nm, entry.path, sz_est, mt_est, is_spec))
                        if track_disconnect:
                            consecutive_io_errors = 0
                        return dirs_out, files_out, None
                    except OSError as exc:
                        last_err = exc
                        if attempt == 0 and not app.stop_flag.is_set():
                            time.sleep(0.4)
                if track_disconnect and is_mtp_mount:
                    consecutive_io_errors += 1
                    if consecutive_io_errors >= 3 or not _is_mount_present_nonblocking():
                        disconnected = True
                return [], [], last_err

            def _probe_live_dir(cand_dir: str):
                """Verify cand_dir is readable and return pre-listed storage roots (zero double-listing!)."""
                cd, cf, ce = _list_dir_once(cand_dir, "", filter_files=True, track_disconnect=False)
                if ce is not None or (not cd and not cf):
                    return False, cd, cf, None, ce
                if not is_mtp_mount:
                    return True, cd, cf, None, None
                lows = {nm.lower() for nm, _ in cd}
                if cf or len(lows & ANDROID_MARKERS) >= 2 or "dcim" in lows or "android" in lows:
                    return True, cd, cf, [("", cand_dir, cd, cf)], None
                if len(cd) <= 4:
                    probed = []
                    last_sub_err = None
                    for st_nm, st_p in cd:
                        if app.stop_flag.is_set():
                            return False, [], [], None, None
                        sd, sf, se = _list_dir_once(st_p, st_nm, filter_files=True, track_disconnect=False)
                        if se is None and (sd or sf):
                            probed.append((st_nm, st_p, sd, sf))
                        elif se is not None:
                            last_sub_err = se
                    if not probed:
                        return False, [], [], None, last_sub_err
                    return True, cd, cf, probed, None
                return True, cd, cf, None, None

            def _try_connect_phone(cur_dir: str, allow_mount: bool = False, reset_stale: bool = False):
                if not reset_stale:
                    ok, d_list, f_list, pre_storages, err = _probe_live_dir(cur_dir)
                    if ok:
                        return cur_dir, d_list, f_list, pre_storages, None
                    if not is_mtp_mount:
                        return cur_dir, d_list, f_list, None, err
                else:
                    err = TimeoutError("stale_mtp_reset")

                checked = set() if reset_stale else {cur_dir}
                if not reset_stale:
                    for cand in find_linux_mtp_phone_dirs(timeout=2.0):
                        if app.stop_flag.is_set() or cand in checked:
                            continue
                        checked.add(cand)
                        c_ok, cd, cf, c_st, ce = _probe_live_dir(cand)
                        if c_ok:
                            return cand, cd, cf, c_st, None
                        if ce is not None:
                            err = ce

                if allow_mount and gio_bin and not app.stop_flag.is_set():
                    app.post_progress(
                        max(2.0, _calc_pct()),
                        "Сброс подвисшего MTP соединения..." if reset_stale else "Подключение MTP телефона...",
                    )
                    if _gentle_mount_gvfs_mtp(reset_stale=reset_stale):
                        time.sleep(0.8)
                        for cand in find_linux_mtp_phone_dirs(timeout=2.0):
                            if app.stop_flag.is_set():
                                break
                            c_ok, cd, cf, c_st, ce = _probe_live_dir(cand)
                            if c_ok:
                                return cand, cd, cf, c_st, None
                return cur_dir, [], [], None, err

            def _run_gio_batch_copy(batch_items: list, rel_path: str) -> tuple:
                """Copy up to 16 small/medium files in ONE `gio copy` D-Bus call with stall watchdog.
                Returns (copied_count, failed_items).
                """
                gio_ctx["seq"] = gio_ctx.get("seq", 0) + 1
                batch_dir = os.path.join(out_dir, f"._lazarus_batch_{os.getpid()}_{gio_ctx['seq']}")
                os.makedirs(batch_dir, exist_ok=True)
                total_batch_bytes = sum((it[2] or 0) for it in batch_items)
                proc = None
                t0 = time.monotonic()
                last_cb = t0
                last_grow_ts = t0
                last_bytes = 0
                is_paused_child = False
                failed = []
                copied_cnt = 0

                def _kill_proc():
                    nonlocal is_paused_child
                    if proc is not None:
                        if is_paused_child and hasattr(signal, "SIGCONT"):
                            try:
                                proc.send_signal(signal.SIGCONT)
                            except Exception:
                                pass
                            is_paused_child = False
                        force_kill_process(proc)

                try:
                    if total_batch_bytes > 0 and not app.check_dest_free_space(out_dir, total_batch_bytes):
                        app.stop_flag.set()
                        return 0, []
                    batch_killed = False
                    cmd = [gio_ctx["bin"], "copy", "--", *[it[1] for it in batch_items], batch_dir]
                    proc = subprocess.Popen(
                        cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=gio_ctx.get("env")
                    )
                    while True:
                        if app.stop_flag.is_set():
                            batch_killed = True
                            _kill_proc()
                            return 0, []
                        if app.pause_event.is_set():
                            if not is_paused_child and hasattr(signal, "SIGSTOP"):
                                try:
                                    proc.send_signal(signal.SIGSTOP)
                                    is_paused_child = True
                                except Exception:
                                    pass
                            while app.pause_event.is_set() and not app.stop_flag.is_set():
                                time.sleep(0.2)
                            if app.stop_flag.is_set():
                                batch_killed = True
                                _kill_proc()
                                return 0, []
                            if is_paused_child and hasattr(signal, "SIGCONT"):
                                try:
                                    proc.send_signal(signal.SIGCONT)
                                    is_paused_child = False
                                except Exception:
                                    pass
                            last_grow_ts = time.monotonic()

                        try:
                            proc.wait(timeout=0.25)
                            break
                        except subprocess.TimeoutExpired:
                            now_t = time.monotonic()
                            cur_b = _stage_total_bytes_fast(batch_dir)
                            if cur_b > last_bytes:
                                last_bytes = cur_b
                                last_grow_ts = now_t
                            if (now_t - last_grow_ts) >= (22.0 if last_bytes == 0 else 35.0):
                                batch_killed = True
                                _kill_proc()
                                break
                            if (now_t - last_cb) >= 0.30 and total_batch_bytes > 0:
                                last_cb = now_t
                                _post_file_progress(
                                    f"Пакет ({len(batch_items)} шт.)",
                                    cur_b,
                                    total_batch_bytes,
                                    cur_b / max(0.05, now_t - t0),
                                )

                    batch_rc = proc.returncode if proc is not None else -1
                    batch_clean = (not batch_killed) and (batch_rc == 0)
                    for item in batch_items:
                        fn, fpath, sz_est, mt_est, is_spec = item
                        if not fn or fn in (".", "..") or "/" in fn or "\\" in fn or "\x00" in fn:
                            continue
                        staged = os.path.join(batch_dir, fn)
                        if not _is_contained_in(batch_dir, staged) or not os.path.isfile(staged):
                            failed.append(item)
                            continue
                        try:
                            actual_sz = os.path.getsize(staged)
                        except OSError:
                            failed.append(item)
                            continue
                        # Never accept truncated files if `gio copy` stalled or exited non-zero!
                        if actual_sz < 2048 or (not batch_clean and (sz_est is None or sz_est <= 0 or actual_sz != sz_est)):
                            failed.append(item)
                            continue
                        b_io = {"err": False, "stopped": False}
                        got = process_phone_file(
                            app, staged, fn, out_dir, want_cats, seen,
                            move_file=True, rel_path=rel_path,
                            pre_size=actual_sz, pre_mtime=mt_est, gio_ctx=None,
                            io_state=b_io,
                        )
                        if b_io.get("stopped") or app.stop_flag.is_set():
                            break
                        if b_io.get("err"):
                            failed.append(item)
                            continue
                        rel_low = rel_path.lower()
                        item_key_low = f"{rel_low}/{fn.lower()}" if rel_low else fn.lower()
                        done_files.add(item_key_low)
                        if got > 0:
                            existing_ns.add((strip_trashed_prefix(fn.lower()), got))
                        copied_cnt += 1
                        nonlocal scanned
                        scanned += got
                finally:
                    _kill_proc()
                    shutil.rmtree(batch_dir, ignore_errors=True)
                return copied_cnt, failed

            def _handle_files(file_items: list, rel_path: str) -> bool:
                nonlocal scanned, files_checked, consecutive_io_errors, disconnected, cur_dir_frac
                if not file_items:
                    return True
                rel_low = rel_path.lower()
                ordered_items = sorted(
                    file_items,
                    key=lambda item: (
                        1 if os.path.splitext(item[0].lower())[1] in VIDEO_EXTS else 0,
                        item[2] if item[2] is not None else 0,
                    ),
                )
                total_in_dir = len(ordered_items)
                io_state = {"err": False}
                all_ok = True

                # Pre-filter already-done / blocked / existing files (case-insensitive!)
                pending = []
                for f_idx, item in enumerate(ordered_items):
                    fn, fpath, sz_est, mt_est, is_spec = item
                    low_fn = fn.lower()
                    item_key_low = f"{rel_low}/{low_fn}" if rel_low else low_fn
                    if item_key_low in done_files or item_key_low in blocked_items:
                        files_checked += 1
                        continue
                    is_thumb_container = "thumbdata" in low_fn
                    clean_low = strip_trashed_prefix(low_fn)
                    if sz_est is not None and sz_est > 0 and not is_thumb_container:
                        already_saved = (clean_low, sz_est) in existing_ns
                        if (not already_saved) and ("." not in clean_low):
                            already_saved = any(
                                (clean_low + cand_ext, sz_est) in existing_ns
                                for cand_ext in EXTENSIONLESS_CANDIDATE_EXTS
                            )
                        if already_saved:
                            done_files.add(item_key_low)
                            files_checked += 1
                            continue
                    pending.append((f_idx, item))

                # Fast batch `gio copy` on Linux GVFS MTP for small/medium known files (< 4 MB)
                idx_p = 0
                while idx_p < len(pending):
                    if app.stop_flag.is_set() or disconnected:
                        return False
                    while app.pause_event.is_set() and not app.stop_flag.is_set():
                        time.sleep(0.2)
                    if app.stop_flag.is_set() or disconnected:
                        return False

                    f_idx, item = pending[idx_p]
                    cur_dir_frac = f_idx / float(total_in_dir)

                    # Build a batch of up to 16 small/medium known-extension files on GVFS MTP
                    if (
                        gio_ctx is not None
                        and gio_ctx.get("enabled")
                        and not item[4]
                        and (item[2] is not None and 4096 <= item[2] < 4 * 1024 * 1024)
                        and bool(os.path.splitext(item[0].lower())[1])
                    ):
                        batch = []
                        batch_bytes = 0
                        batch_names = set()
                        while idx_p < len(pending) and len(batch) < 16 and batch_bytes < 16 * 1024 * 1024:
                            _, cand = pending[idx_p]
                            c_sz = cand[2]
                            if (
                                cand[4]
                                or c_sz is None
                                or not (4096 <= c_sz < 4 * 1024 * 1024)
                                or not os.path.splitext(cand[0].lower())[1]
                                or cand[0] in batch_names
                            ):
                                break
                            batch.append(cand)
                            batch_names.add(cand[0])
                            batch_bytes += c_sz
                            idx_p += 1

                        if len(batch) >= 2:
                            files_checked += len(batch)
                            _post_live(rel_path or batch[0][0])
                            ok_cnt, failed_items = _run_gio_batch_copy(batch, rel_path)
                            if ok_cnt > 0:
                                consecutive_io_errors = 0
                                cp_writer.maybe_save(_build_phone_cp)
                                _post_live(rel_path or batch[-1][0])
                            if not failed_items:
                                continue
                            # Fall back to single-file handling ONLY for the failed item(s)
                            retry_queue = failed_items
                        else:
                            retry_queue = batch
                    else:
                        idx_p += 1
                        retry_queue = [item]

                    for fn, fpath, sz_est, mt_est, is_spec in retry_queue:
                        if app.stop_flag.is_set() or disconnected:
                            return False
                        files_checked += 1
                        low_fn = fn.lower()
                        item_key_low = f"{rel_low}/{low_fn}" if rel_low else low_fn
                        is_thumb_container = "thumbdata" in low_fn
                        clean_low = strip_trashed_prefix(low_fn)

                        _post_live(rel_path or fn)
                        io_state["err"] = False
                        io_state["stopped"] = False
                        got = process_phone_file(
                            app,
                            fpath,
                            fn,
                            out_dir,
                            want_cats,
                            seen,
                            move_file=False,
                            rel_path=rel_path,
                            pre_size=sz_est,
                            pre_mtime=mt_est,
                            gio_ctx=gio_ctx,
                            progress_cb=_post_file_progress,
                            io_state=io_state,
                        )
                        if io_state.get("stopped") or app.stop_flag.is_set():
                            return False
                        if io_state["err"]:
                            blocked_items.add(item_key_low)
                            cp_writer.maybe_save(_build_phone_cp)
                            consecutive_io_errors += 1
                            if is_mtp_mount and (consecutive_io_errors >= 4 or not _is_mount_present_nonblocking()):
                                disconnected = True
                                return False
                            all_ok = False
                            continue

                        consecutive_io_errors = 0
                        scanned += got
                        done_files.add(item_key_low)
                        if got > 0 and not is_thumb_container:
                            existing_ns.add((clean_low, got))
                        cp_writer.maybe_save(_build_phone_cp)
                        _post_live(rel_path or fn)

                cur_dir_frac = 0.0
                return all_ok

            dir_fail_counts = {}

            def _walk_phone_dir(cur_path: str, rel_path: str, depth: int = 0, allow_cache: bool = True) -> bool:
                nonlocal dirs_done, stage_dirs_done
                if depth > 14 or app.stop_flag.is_set() or disconnected:
                    return False
                while app.pause_event.is_set() and not app.stop_flag.is_set():
                    time.sleep(0.2)
                if app.stop_flag.is_set() or disconnected:
                    return False

                rel_low = rel_path.lower()
                if rel_low and (rel_low in done_dirs or rel_low in blocked_items):
                    return True

                dirs_done += 1
                stage_dirs_done += 1
                _post_live(rel_path or os.path.basename(cur_path) or "Телефон", force=(dirs_done <= 3))
                dir_items, file_items, list_err = _list_dir_once(cur_path, rel_path, filter_files=True)
                if list_err is not None:
                    if depth >= 2 and rel_low and not app.stop_flag.is_set():
                        dir_fail_counts[rel_low] = dir_fail_counts.get(rel_low, 0) + 1
                        if dir_fail_counts[rel_low] >= 2:
                            blocked_items.add(rel_low)
                            cp_writer.maybe_save(_build_phone_cp, force=True)
                            if not disconnected:
                                return True
                    return False
                if disconnected:
                    return False

                files_ok = _handle_files(file_items, rel_path)
                if app.stop_flag.is_set() or disconnected:
                    return False

                filtered_dirs = []
                for dnm, dpath in dir_items:
                    dlow = dnm.lower()
                    if dlow in HARD_SKIP_DIRS:
                        continue
                    if (not allow_cache) and dlow == "cache":
                        continue
                    filtered_dirs.append((dnm, dpath))
                filtered_dirs.sort(key=lambda pair: phone_dir_priority(pair[0], rel_path))

                subs_ok = True
                for dnm, dpath in filtered_dirs:
                    if app.stop_flag.is_set() or disconnected:
                        return False
                    next_rel = f"{rel_path}/{dnm}" if rel_path else dnm
                    if not _walk_phone_dir(dpath, next_rel, depth + 1, allow_cache=allow_cache):
                        subs_ok = False

                if files_ok and subs_ok and rel_low and not app.stop_flag.is_set() and not disconnected:
                    if depth >= 2 or file_items or filtered_dirs:
                        done_dirs.add(rel_low)
                        cp_writer.maybe_save(_build_phone_cp)
                return files_ok and subs_ok

            app.post_progress(2.0, "Подключение к памяти телефона...")
            reconnect_attempts = 0
            max_reconnect_attempts = 20

            while not app.stop_flag.is_set():
                disconnected = False
                consecutive_io_errors = 0
                live_dir, top_dirs, top_files, pre_storages, top_err = _try_connect_phone(
                    phone_dir, allow_mount=(reconnect_attempts == 0)
                )
                if live_dir != phone_dir:
                    phone_dir = live_dir
                    if isinstance(app.selected_source, dict) and app.selected_source.get("kind") == "phone":
                        app.selected_source["device"] = live_dir
                        app.selected_source["mount"] = live_dir
                    is_mtp_mount = any(
                        tok in phone_dir.lower() for tok in ("/gvfs/", "mtp:", "gphoto2:", "kio-fuse-")
                    )
                    is_gvfs_mtp = sys.platform.startswith("linux") and ("/gvfs/" in phone_dir.lower())
                    if is_gvfs_mtp and gio_bin and gio_ctx is None:
                        gio_ctx = {
                            "enabled": True, "bin": gio_bin, "env": clean_linux_env,
                            "ok": 0, "consec_fail": 0, "seq": 0,
                        }

                if top_err is not None:
                    stop_reason = (
                        "Нет доступа к телефону — переподключите кабель («Передача файлов») и закройте файловый менеджер"
                    )
                    break
                if not top_dirs and not top_files:
                    stop_reason = (
                        "Память телефона пуста — разблокируйте экран и выберите «Передача файлов» (MTP)"
                    )
                    break

                storage_roots = pre_storages or []
                if not storage_roots:
                    top_dir_lows = {nm.lower() for nm, _ in top_dirs}
                    if len(top_dir_lows & ANDROID_MARKERS) >= 2 or "dcim" in top_dir_lows or "android" in top_dir_lows:
                        storage_roots = [("", phone_dir, top_dirs, top_files)]

                if storage_roots:
                    non_empty_roots = [r for r in storage_roots if r[2] or r[3]]
                    if not non_empty_roots and is_mtp_mount and not app.stop_flag.is_set() and not disconnected:
                        stop_reason = (
                            "Память телефона пуста — разблокируйте экран и выберите «Передача файлов» (MTP)"
                        )
                        break
                    active_zone_order = [
                        z for z in ("camera", "media", "messengers", "other_android") if zones.get(z)
                    ]
                    zone_count = max(1, len(active_zone_order))
                    total_stages = max(1, len(non_empty_roots) * zone_count)

                    for st_idx, (st_nm, _st_p, r_dirs, r_files) in enumerate(non_empty_roots):
                        if app.stop_flag.is_set() or disconnected:
                            break
                        root_map = {nm.lower(): (nm, p) for nm, p in r_dirs}
                        prefix = f"{st_nm}/" if st_nm else ""
                        android_pkgs_loaded = False
                        messenger_pkgs = []
                        other_android_pkgs = []

                        def _load_android_pkgs():
                            nonlocal android_pkgs_loaded
                            if "android" not in root_map or app.stop_flag.is_set() or disconnected:
                                return
                            and_nm, and_p = root_map["android"]
                            app.post_progress(
                                min(94.0, stage_base_pct + 2.0),
                                f"Поиск кэша мессенджеров: {prefix}{and_nm}...",
                            )
                            a_dirs, _, _ = _list_dir_once(and_p, f"{prefix}{and_nm}", filter_files=False)
                            if disconnected:
                                return
                            for sub_target in ("media", "data"):
                                for snm, sp in a_dirs:
                                    if snm.lower() != sub_target or app.stop_flag.is_set() or disconnected:
                                        continue
                                    pkgs, _, _ = _list_dir_once(sp, f"{prefix}{and_nm}/{snm}", filter_files=False)
                                    if disconnected:
                                        return
                                    for pnm, pp in pkgs:
                                        if is_junk_android_pkg(pnm):
                                            continue
                                        prel = f"{prefix}{and_nm}/{snm}/{pnm}"
                                        if is_messenger_or_gallery_pkg(pnm):
                                            messenger_pkgs.append((pnm, pp, prel))
                                        else:
                                            other_android_pkgs.append((pnm, pp, prel))
                            messenger_pkgs.sort(key=lambda x: phone_dir_priority(x[0], "android/data"))
                            android_pkgs_loaded = True

                        for z_idx, z_name in enumerate(active_zone_order):
                            if app.stop_flag.is_set() or disconnected:
                                break
                            stage_num = st_idx * zone_count + z_idx
                            stage_base_pct = 4.0 + (stage_num / total_stages) * 88.0
                            stage_span_pct = 88.0 / total_stages
                            stage_dirs_done = 0

                            if z_name == "messengers":
                                for top_m in MESSENGER_TOP_DIRS:
                                    if top_m in root_map and not app.stop_flag.is_set() and not disconnected:
                                        nm, dp = root_map[top_m]
                                        _walk_phone_dir(dp, f"{prefix}{nm}", 1, allow_cache=True)
                                if not android_pkgs_loaded and not app.stop_flag.is_set() and not disconnected:
                                    _load_android_pkgs()
                                for _, pp, prel in messenger_pkgs:
                                    if app.stop_flag.is_set() or disconnected:
                                        break
                                    _walk_phone_dir(pp, prel, 3, allow_cache=True)

                            elif z_name == "camera":
                                for top_c in CAMERA_TOP_DIRS:
                                    if top_c in root_map and not app.stop_flag.is_set() and not disconnected:
                                        nm, dp = root_map[top_c]
                                        _walk_phone_dir(dp, f"{prefix}{nm}", 1, allow_cache=True)

                            elif z_name == "media":
                                if r_files and not app.stop_flag.is_set() and not disconnected:
                                    _handle_files(r_files, st_nm)
                                for top_med in MEDIA_TOP_DIRS:
                                    if top_med in root_map and not app.stop_flag.is_set() and not disconnected:
                                        nm, dp = root_map[top_med]
                                        _walk_phone_dir(dp, f"{prefix}{nm}", 1, allow_cache=True)

                            elif z_name == "other_android":
                                if r_files and (not zones.get("media")) and not app.stop_flag.is_set() and not disconnected:
                                    _handle_files(r_files, st_nm)
                                for nm, dp in r_dirs:
                                    if nm.lower() in HANDLED_ANDROID_ROOTS or nm.lower() in HARD_SKIP_DIRS:
                                        continue
                                    if app.stop_flag.is_set() or disconnected:
                                        break
                                    _walk_phone_dir(dp, f"{prefix}{nm}", 1, allow_cache=False)
                                if not android_pkgs_loaded and not app.stop_flag.is_set() and not disconnected:
                                    _load_android_pkgs()
                                for _, pp, prel in other_android_pkgs:
                                    if app.stop_flag.is_set() or disconnected:
                                        break
                                    _walk_phone_dir(pp, prel, 3, allow_cache=False)
                else:
                    _handle_files(top_files, "")
                    filtered_top = [(dnm, dpath) for dnm, dpath in top_dirs if dnm.lower() not in HARD_SKIP_DIRS]
                    filtered_top.sort(key=lambda pair: phone_dir_priority(pair[0], ""))
                    for dnm, dpath in filtered_top:
                        if app.stop_flag.is_set() or disconnected:
                            break
                        _walk_phone_dir(dpath, dnm, 1, allow_cache=True)

                if app.stop_flag.is_set():
                    break

                if disconnected and is_mtp_mount:
                    cp_writer.maybe_save(_build_phone_cp, force=True)
                    reconnect_attempts += 1
                    if reconnect_attempts > max_reconnect_attempts:
                        stop_reason = "Телефон многократно отключался · Прогресс сохранён (можно продолжить позже)"
                        break
                    app.post_progress(
                        _calc_pct(),
                        f"MTP подвис/отошёл ({reconnect_attempts}/{max_reconnect_attempts}) — сброс соединения (или передёрните кабель)...",
                    )
                    reconnected = False
                    wait_start = time.monotonic()
                    last_mount_try = wait_start - 15.0
                    did_initial_reset = False
                    backoff = 2.0
                    while not app.stop_flag.is_set() and (time.monotonic() - wait_start) < 300.0:
                        now_w = time.monotonic()
                        do_reset = not did_initial_reset
                        do_mount = do_reset or ((now_w - last_mount_try) >= 15.0)
                        if do_mount:
                            last_mount_try = now_w
                        if do_reset:
                            did_initial_reset = True
                        new_dir, nd, nf, _, nerr = _try_connect_phone(
                            phone_dir, allow_mount=do_mount, reset_stale=do_reset
                        )
                        if nerr is None and (nd or nf):
                            phone_dir = new_dir
                            if gio_ctx is not None:
                                gio_ctx["enabled"] = True
                                gio_ctx["consec_fail"] = 0
                            app.post_progress(_calc_pct(), "Телефон снова подключён — продолжаю с места остановки...")
                            reconnected = True
                            break
                        steps = int(backoff / 0.25)
                        for _ in range(steps):
                            if app.stop_flag.is_set():
                                break
                            time.sleep(0.25)
                        backoff = min(6.0, backoff + 1.0)
                    if reconnected:
                        continue
                    stop_reason = "Кабель отключён · Весь прогресс сохранён в чекпоинт"
                    break

                completed_cleanly = True
                break
    except Exception as exc:
        stop_reason = f"Ошибка чтения телефона: {exc}"
    finally:
        if completed_cleanly:
            clear_checkpoint(out_dir)
        else:
            cp_writer.maybe_save(_build_phone_cp, force=True)
        # Clean up any leftover temp files
        try:
            prefixes = (f"._lazarus_tmp_{os.getpid()}_", f"._lazarus_thumb_{os.getpid()}_", f"._lazarus_batch_{os.getpid()}_")
            for fn_tmp in os.listdir(out_dir):
                if fn_tmp.startswith(prefixes):
                    p_tmp = os.path.join(out_dir, fn_tmp)
                    try:
                        if os.path.isdir(p_tmp):
                            shutil.rmtree(p_tmp, ignore_errors=True)
                        else:
                            os.remove(p_tmp)
                    except OSError:
                        pass
        except OSError:
            pass
        app.write_report(out_dir, phone_dir, scanned, completed_cleanly)
        app.post_finish(scanned, completed_cleanly, stop_reason)


def _wait_for_win_mtp_reconnect(app, mtp_name: str, max_wait_sec: float = 300.0) -> bool:
    """Wait for Windows MTP phone reconnect using fast WPD-only polling (no PowerShell storm)."""
    t0 = time.monotonic()
    target_low = (mtp_name or "").lower()
    while not app.stop_flag.is_set() and (time.monotonic() - t0) < max_wait_sec:
        devs = find_windows_mtp_devices(allow_ps_fallback=False)
        if devs:
            if not target_low or any(target_low in (d.get("name") or "").lower() for d in devs):
                for _ in range(8):
                    if app.stop_flag.is_set():
                        return False
                    time.sleep(0.25)
                return True
        for _ in range(10):
            if app.stop_flag.is_set():
                return False
            time.sleep(0.25)
    return False


def _stage_total_bytes_fast(stage_root: str) -> int:
    total = 0
    try:
        stack = [stage_root]
        while stack:
            cur = stack.pop()
            with os.scandir(cur) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
                    elif entry.is_file(follow_symlinks=False) and not entry.name.startswith("_"):
                        try:
                            total += entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            pass
    except OSError:
        pass
    return total


def run_win_mtp_worker(app, src: dict, out_dir: str, want_cats: set, resume_cp=None, zones_snap=None):
    """Clean Windows WPD (primary) + PowerShell Shell.Application (fallback) supervisor.

    Fixes v8.0.7 bottlenecks:
      - Removes 499 lines of dead `_run_win_wpd_mtp`
      - Throttled compact JSON checkpointing (no O(N^2) indent=2 rewrite every 5 files)
      - Raises WPD session rotation from 60 files -> 400 files / 10 min
      - Drains ALL trailing FILE/DONE_DIR events before deleting stage_root
      - PowerShell fallback uses List[object] (O(N)) instead of O(N^2) `+=`
    """
    mtp_path = src.get("mtp_path") or src["device"].replace("win_mtp::", "", 1)
    mtp_name = src.get("mtp_name") or "Android / MTP"
    scanned = 0
    completed_cleanly = False
    stop_reason = ""
    seen = set()
    completed_dirs = set()
    completed_files = set()
    blocked_items = set()

    existing_rows = []
    existing_ns, existing_counts, existing_count, existing_bytes = scan_existing_recovered(
        out_dir, stop_evt=app.stop_flag, rows_out=existing_rows
    )
    if existing_count > 0:
        app.seed_existing_metrics(existing_counts, existing_count, existing_bytes, existing_rows)

    if isinstance(resume_cp, dict):
        completed_dirs = {str(x) for x in (resume_cp.get("done_dirs") or []) if x}
        completed_files = {str(x) for x in (resume_cp.get("done_files") or []) if x}
        blocked_items = {str(x) for x in (resume_cp.get("blocked_items") or []) if x}
        seen |= {str(x) for x in (resume_cp.get("seen_fps") or []) if x}
        scanned = int(resume_cp.get("scanned", 0) or 0)

    stage_root = os.path.join(out_dir, f"_lazarus_mtp_{os.getpid()}")
    os.makedirs(stage_root, exist_ok=True)
    cp_writer = ThrottledCheckpoint(out_dir, min_interval_sec=6.0, min_updates=25)

    def _build_win_cp():
        counts_snap, found_snap, rec_bytes_snap, seq_snap = app.get_metrics_snapshot()
        if not completed_files and not completed_dirs and not blocked_items and found_snap == 0:
            return None
        return {
            "kind": "win_mtp",
            "device": src.get("device", ""),
            "mtp_name": mtp_name,
            "done_dirs": list(completed_dirs),
            "done_files": list(completed_files),
            "blocked_items": list(blocked_items),
            "seen_fps": list(seen),
            "counts": counts_snap,
            "found_count": found_snap,
            "file_seq": seq_snap,
            "recovered_bytes": rec_bytes_snap,
            "scanned": scanned,
        }

    allowed_exts = _allowed_exts_for_cats(want_cats)
    zones = dict(zones_snap) if isinstance(zones_snap, dict) else app.get_phone_zones()
    wpd_stalls = 0
    wpd_reconnects = 0
    wpd_rotations = 0
    wpd_available = True
    wpd_ever_worked = False
    wpd_run_idx = 0
    wpd_files_processed = max(0, app.found_count)
    wpd_dirs_done = 0

    def _wpd_pct() -> float:
        return min(95.0, 5.0 + 90.0 * (1.0 - 1.0 / (1.0 + (wpd_dirs_done * 0.5 + wpd_files_processed * 0.08) / 25.0)))

    win_keep_awake(True)
    try:
        # Phase 1: Native isolated Windows WPD worker (direct C IStream, no Explorer popups)
        while wpd_available and not app.stop_flag.is_set() and wpd_stalls < 30 and wpd_reconnects < 12:
            wpd_run_idx += 1
            run_stage = os.path.join(stage_root, f"wpd_r_{wpd_run_idx}")
            os.makedirs(run_stage, exist_ok=True)
            cfg_file = os.path.join(run_stage, "_cfg.json")
            events_file = os.path.join(run_stage, "_events.jsonl")
            stop_file = os.path.join(run_stage, "_stop.flag")
            pause_file = os.path.join(run_stage, "_pause.flag")

            cfg_payload = {
                "targetPath": mtp_path,
                "targetName": mtp_name,
                "stageRoot": run_stage,
                "stopFile": stop_file,
                "pauseFile": pause_file,
                "eventsFile": events_file,
                "allowedExts": list(allowed_exts),
                "skipItems": list(completed_files | blocked_items),
                "doneDirs": list(completed_dirs),
                "existingNS": [f"{nm}|{sz}" for nm, sz in existing_ns],
                "zones": zones,
                "maxFilesPerSession": 400,
                "maxSessionSec": 600.0,
            }
            with open(cfg_file, "w", encoding="utf-8") as cf:
                json.dump(cfg_payload, cf, ensure_ascii=False, separators=(",", ":"))
            open(events_file, "w", encoding="utf-8").close()

            app.post_progress(
                _wpd_pct(),
                f"Подключение WPD к {mtp_name} (сессия #{wpd_run_idx})...",
            )
            proc = spawn_wpd_worker_process(cfg_file)
            ev_pos = 0
            last_event_ts = time.monotonic()
            last_ui_ts = 0.0
            active_tmp_path = ""
            active_key = ""
            active_name = ""
            active_size = 0
            active_fast = False
            active_start_ts = 0.0
            active_last_grow_ts = 0.0
            active_last_bytes = 0
            last_dir = ""
            run_result = ""
            run_err = ""

            def _handle_wpd_event(ev: dict):
                nonlocal wpd_ever_worked, wpd_dirs_done, wpd_files_processed, scanned
                nonlocal active_tmp_path, active_key, active_name, active_size, active_fast
                nonlocal active_start_ts, active_last_grow_ts, active_last_bytes, last_dir
                nonlocal run_result, run_err, last_ui_ts, last_event_ts

                t = ev.get("t", "")
                last_event_ts = time.monotonic()

                if t == "WPD_READY":
                    wpd_ever_worked = True
                elif t == "DIR":
                    last_dir = str(ev.get("rel") or "")
                    active_tmp_path = ""
                    now = time.monotonic()
                    if now - last_ui_ts >= 0.25:
                        last_ui_ts = now
                        app.post_progress(_wpd_pct(), f"WPD: {last_dir[-42:]} · сохранено: {app.found_count}")
                elif t == "TRY":
                    active_key = str(ev.get("key") or "")
                    active_name = str(ev.get("name") or "")
                    active_size = int(ev.get("size") or 0)
                    active_tmp_path = str(ev.get("tmp") or "")
                    active_fast = bool(ev.get("fast"))
                    active_start_ts = time.monotonic()
                    active_last_grow_ts = active_start_ts
                    active_last_bytes = 0
                elif t == "FILE":
                    wpd_ever_worked = True
                    tmp_p = str(ev.get("tmp") or "")
                    rel_p = str(ev.get("rel") or "")
                    nm = str(ev.get("name") or "")
                    fsize_est = int(ev.get("size") or 0)
                    if tmp_p == active_tmp_path:
                        active_tmp_path = ""
                    if tmp_p and _is_contained_in(run_stage, tmp_p) and os.path.isfile(tmp_p):
                        w_io = {"err": False, "stopped": False}
                        got = process_phone_file(
                            app, tmp_p, nm, out_dir, want_cats, seen, move_file=True, rel_path=rel_p, io_state=w_io
                        )
                        if not (w_io.get("stopped") or app.stop_flag.is_set()):
                            scanned += got
                            wpd_files_processed += 1
                            key_full = f"{rel_p}/{nm}" if rel_p else nm
                            completed_files.add(key_full)
                            if got > 0:
                                existing_ns.add((strip_trashed_prefix(nm.lower()), got))
                            elif fsize_est > 0:
                                existing_ns.add((strip_trashed_prefix(nm.lower()), fsize_est))
                        try:
                            if os.path.exists(tmp_p):
                                os.remove(tmp_p)
                        except OSError:
                            pass
                        cp_writer.maybe_save(_build_win_cp)
                        now = time.monotonic()
                        if now - last_ui_ts >= 0.20:
                            last_ui_ts = now
                            _, f_cnt, r_bytes, _ = app.get_metrics_snapshot()
                            app.post_progress(
                                _wpd_pct(),
                                f"WPD: {nm[:32]} · сохранено: {f_cnt} ({format_size(r_bytes)})",
                            )
                elif t == "DONE_DIR":
                    rel_d = str(ev.get("rel") or "")
                    if rel_d:
                        completed_dirs.add(rel_d)
                        wpd_dirs_done += 1
                        cp_writer.maybe_save(_build_win_cp)
                elif t == "SKIP_DONE":
                    k = str(ev.get("key") or "")
                    if k:
                        completed_files.add(k)
                elif t == "SKIP_FAIL":
                    k = str(ev.get("key") or "")
                    if k:
                        blocked_items.add(k)
                        if k == active_key:
                            active_tmp_path = ""
                        cp_writer.maybe_save(_build_win_cp)
                elif t in ("WPD_DONE", "WPD_ROTATE", "WPD_DISCONNECTED", "WPD_EMPTY", "WPD_NOT_FOUND", "WPD_IMPORT_FAIL", "WPD_ERROR"):
                    run_result = t
                    run_err = str(ev.get("err") or "")

            def _drain_events():
                nonlocal ev_pos
                ev_pos, new_lines = _read_jsonl_complete_lines(events_file, ev_pos)
                for ln in new_lines:
                    try:
                        _handle_wpd_event(json.loads(ln))
                    except Exception:
                        continue
                return bool(new_lines)

            was_paused = False
            try:
                while True:
                    if app.stop_flag.is_set():
                        try:
                            open(stop_file, "w").close()
                        except OSError:
                            pass
                        force_kill_process(proc)
                        break

                    if app.pause_event.is_set():
                        was_paused = True
                        if not os.path.exists(pause_file):
                            try:
                                open(pause_file, "w").close()
                            except OSError:
                                pass
                    else:
                        if os.path.exists(pause_file):
                            try:
                                os.remove(pause_file)
                            except OSError:
                                pass
                        if was_paused:
                            was_paused = False
                            now_res = time.monotonic()
                            last_event_ts = now_res
                            active_last_grow_ts = now_res

                    had_events = _drain_events()
                    if run_result:
                        if run_result in ("WPD_DONE", "WPD_ROTATE"):
                            try:
                                proc.wait(timeout=0.8)
                            except Exception:
                                pass
                        break

                    if proc.poll() is not None:
                        _drain_events()  # Drain ALL trailing FILE/DONE_DIR events before cleanup!
                        break

                    # Watchdog for stalled file transfer or hung directory listing
                    now = time.monotonic()
                    if not app.pause_event.is_set():
                        if active_tmp_path and _is_contained_in(run_stage, active_tmp_path):
                            cur_b = 0
                            try:
                                if os.path.exists(active_tmp_path):
                                    cur_b = os.path.getsize(active_tmp_path)
                            except OSError:
                                cur_b = 0
                            if cur_b > active_last_bytes:
                                active_last_bytes = cur_b
                                active_last_grow_ts = now
                            no_grow_lim = 35.0 if active_fast else 90.0
                            if (now - active_last_grow_ts) > no_grow_lim:
                                run_result = "WPD_FILE_STALL"
                                force_kill_process(proc)
                                break
                        elif (now - last_event_ts) > 60.0:
                            run_result = "WPD_DIR_TIMEOUT"
                            force_kill_process(proc)
                            break

                    if not had_events:
                        time.sleep(0.05)
            finally:
                force_kill_process(proc)
                _drain_events()
                cp_writer.maybe_save(_build_win_cp, force=True)
                shutil.rmtree(run_stage, ignore_errors=True)

            if app.stop_flag.is_set():
                break

            if run_result == "WPD_DONE":
                completed_cleanly = True
                break
            if run_result == "WPD_ROTATE":
                wpd_rotations += 1
                time.sleep(0.8)
                continue
            if run_result in ("WPD_IMPORT_FAIL", "WPD_NOT_FOUND") and not wpd_ever_worked:
                set_wpd_last_error(run_err or run_result)
                wpd_available = False
                break
            if run_result == "WPD_FILE_STALL":
                wpd_stalls += 1
                if active_key:
                    blocked_items.add(active_key)
                cp_writer.maybe_save(_build_win_cp, force=True)
                continue
            if run_result == "WPD_DIR_TIMEOUT":
                wpd_stalls += 1
                if last_dir:
                    blocked_items.add(last_dir)
                cp_writer.maybe_save(_build_win_cp, force=True)
                continue
            if run_result in ("WPD_DISCONNECTED", "WPD_EMPTY", "WPD_ERROR", ""):
                wpd_reconnects += 1
                set_wpd_last_error(run_err or run_result)
                win_soft_reset_wpd_device(mtp_name)
                app.post_progress(_wpd_pct(), f"Переподключение WPD ({wpd_reconnects}/12) — жду телефон...")
                if not _wait_for_win_mtp_reconnect(app, mtp_name, max_wait_sec=180.0):
                    stop_reason = "Телефон отключён · Весь прогресс сохранён"
                    break
                continue

        # Phase 2: Fallback to PowerShell Shell.Application ONLY if WPD unavailable
        if not completed_cleanly and not app.stop_flag.is_set() and not wpd_available:
            app.post_progress(5.0, f"Резервный режим Windows MTP ({mtp_name})...")
            popup_stop = threading.Event()
            popup_t = threading.Thread(target=dismiss_win_mtp_error_popups, args=(popup_stop,), daemon=True)
            popup_t.start()
            try:
                ps_stage = os.path.join(stage_root, "ps_fallback")
                os.makedirs(ps_stage, exist_ok=True)
                ps_cfg = os.path.join(ps_stage, "_cfg.json")
                ps_ev = os.path.join(ps_stage, "_events.jsonl")
                ps_stop = os.path.join(ps_stage, "_stop.flag")
                ps_file = os.path.join(ps_stage, "_copy.ps1")

                with open(ps_cfg, "w", encoding="utf-8") as cf:
                    json.dump(
                        {
                            "targetPath": mtp_path,
                            "targetName": mtp_name,
                            "stageRoot": ps_stage,
                            "stopFile": ps_stop,
                            "eventsFile": ps_ev,
                            "allowedExts": list(allowed_exts),
                            "skipItems": list(completed_files | blocked_items),
                            "doneDirs": list(completed_dirs),
                        },
                        cf,
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                open(ps_ev, "w", encoding="utf-8").close()

                # Clean O(N) List[object] + JSONL PowerShell fallback (no O(N^2) `+=` or pipe breakage!)
                ps_code = r"""
param([string]$CfgPath)
$ErrorActionPreference = 'SilentlyContinue'
$cfg = Get-Content -LiteralPath $CfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
$sh = New-Object -ComObject Shell.Application
$pc = $sh.Namespace(17)
$dev = $null
foreach ($it in $pc.Items()) {
    if ([string]$it.Path -eq $cfg.targetPath -or [string]$it.Name -eq $cfg.targetName) { $dev = $it; break }
}
function Emit($ht) {
    $line = ($ht | ConvertTo-Json -Compress)
    [System.IO.File]::AppendAllText($cfg.eventsFile, $line + "`n", [System.Text.Encoding]::UTF8)
}
if (-not $dev) { Emit @{t='PS_NOT_FOUND'}; exit 0 }
$exts = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($e in $cfg.allowedExts) { [void]$exts.Add($e) }
$skip = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($s in $cfg.skipItems) { [void]$skip.Add($s) }
$doneD = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($d in $cfg.doneDirs) { [void]$doneD.Add($d) }
$seq = 0
function Walk-Folder($folder, [string]$rel, [int]$depth) {
    if ($depth -gt 14 -or (Test-Path -LiteralPath $cfg.stopFile)) { return }
    if ($doneD.Contains($rel)) { return }
    Emit @{t='DIR'; rel=$rel}
    $dirs = New-Object 'System.Collections.Generic.List[object]'
    $files = New-Object 'System.Collections.Generic.List[object]'
    foreach ($it in $folder.Items()) {
        if (Test-Path -LiteralPath $cfg.stopFile) { return }
        if ($it.IsFolder) { $dirs.Add($it) } else { $files.Add($it) }
    }
    foreach ($it in $files) {
        if (Test-Path -LiteralPath $cfg.stopFile) { return }
        $nm = [string]$it.Name
        $key = "$rel/$nm"
        if ($skip.Contains($key)) { continue }
        $ext = [System.IO.Path]::GetExtension($nm)
        if ($ext -and -not $exts.Contains($ext) -and $nm -notlike '*thumbdata*') { continue }
        $seq++
        $slot = Join-Path $cfg.stageRoot "s_$seq"
        New-Item -ItemType Directory -Path $slot -Force | Out-Null
        $dstNs = $sh.Namespace($slot)
        $dstNs.CopyHere($it, 1556)
        $copied = $null
        for ($w = 0; $w -lt 200; $w++) {
            Start-Sleep -Milliseconds 100
            $found = @(Get-ChildItem -LiteralPath $slot -File)
            if ($found.Count -gt 0 -and $found[0].Length -gt 0) { $copied = $found[0].FullName; break }
        }
        if ($copied) {
            Emit @{t='FILE'; tmp=$copied; rel=$rel; name=$nm; slot=$slot}
        } else {
            Remove-Item -LiteralPath $slot -Recurse -Force
            Emit @{t='SKIP_FAIL'; key=$key}
        }
    }
    foreach ($d in $dirs) {
        if (Test-Path -LiteralPath $cfg.stopFile) { return }
        $dn = [string]$d.Name
        if ($dn -in @('obb','code_cache','lib','oat','dex','webview','logs','log')) { continue }
        Walk-Folder $d.GetFolder "$rel/$dn" ($depth + 1)
    }
    Emit @{t='DONE_DIR'; rel=$rel}
}
foreach ($st in $dev.GetFolder.Items()) {
    if (Test-Path -LiteralPath $cfg.stopFile) { break }
    if ($st.IsFolder) { Walk-Folder $st.GetFolder ([string]$st.Name) 1 }
}
Emit @{t='PS_DONE'}
"""
                with open(ps_file, "w", encoding="utf-8-sig") as pf:
                    pf.write(ps_code)
                proc = spawn_windows_mtp_powershell(ps_file, ps_cfg)
                ev_pos = 0
                ps_done = False

                def _drain_ps():
                    nonlocal ev_pos, scanned, ps_done, wpd_files_processed, wpd_dirs_done
                    ev_pos, new_lines = _read_jsonl_complete_lines(ps_ev, ev_pos)
                    for ln in new_lines:
                        try:
                            ev = json.loads(ln)
                        except Exception:
                            continue
                        t = ev.get("t")
                        if t == "FILE":
                            tmp_p = str(ev.get("tmp") or "")
                            rel_p = str(ev.get("rel") or "")
                            nm = str(ev.get("name") or "")
                            slot = str(ev.get("slot") or "")
                            if tmp_p and _is_contained_in(ps_stage, tmp_p) and os.path.isfile(tmp_p):
                                ps_io = {"err": False, "stopped": False}
                                got = process_phone_file(app, tmp_p, nm, out_dir, want_cats, seen, move_file=True, rel_path=rel_p, io_state=ps_io)
                                if not (ps_io.get("stopped") or app.stop_flag.is_set()):
                                    scanned += got
                                    wpd_files_processed += 1
                                    completed_files.add(f"{rel_p}/{nm}" if rel_p else nm)
                                    cp_writer.maybe_save(_build_win_cp)
                            if slot and _is_contained_in(ps_stage, slot):
                                shutil.rmtree(slot, ignore_errors=True)
                        elif t == "DONE_DIR":
                            if ev.get("rel"):
                                completed_dirs.add(ev["rel"])
                                wpd_dirs_done += 1
                                cp_writer.maybe_save(_build_win_cp)
                        elif t == "SKIP_FAIL":
                            if ev.get("key"):
                                blocked_items.add(ev["key"])
                        elif t == "DIR":
                            _, f_cnt, _, _ = app.get_metrics_snapshot()
                            app.post_progress(_wpd_pct(), f"MTP: {str(ev.get('rel') or '')[-42:]} · сохранено: {f_cnt}")
                        elif t == "PS_DONE":
                            ps_done = True

                try:
                    while not app.stop_flag.is_set():
                        _drain_ps()
                        if ps_done or proc.poll() is not None:
                            _drain_ps()
                            break
                        time.sleep(0.1)
                finally:
                    try:
                        open(ps_stop, "w").close()
                    except OSError:
                        pass
                    force_kill_process(proc)
                    _drain_ps()
                    shutil.rmtree(ps_stage, ignore_errors=True)
                if ps_done and not app.stop_flag.is_set():
                    completed_cleanly = True
            finally:
                popup_stop.set()
    except Exception as exc:
        stop_reason = f"Ошибка Windows MTP: {exc}"
    finally:
        win_keep_awake(False)
        if completed_cleanly:
            clear_checkpoint(out_dir)
        else:
            cp_writer.maybe_save(_build_win_cp, force=True)
        shutil.rmtree(stage_root, ignore_errors=True)
        app.write_report(out_dir, f"Windows MTP: {mtp_name}", scanned, completed_cleanly)
        app.post_finish(scanned, completed_cleanly, stop_reason)
