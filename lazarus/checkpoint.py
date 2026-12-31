"""Fast, compact, atomic checkpointing with throttling and legacy compatibility."""

import json
import os
import tempfile
import threading
import time

from .constants import CHECKPOINT_FILENAME, LEGACY_CHECKPOINT_FILENAMES


def save_checkpoint(out_dir: str, payload: dict):
    """Atomically write compact JSON checkpoint without following symlinks."""
    if not out_dir:
        return
    tmp = ""
    try:
        os.makedirs(out_dir, exist_ok=True)
        cp = os.path.join(out_dir, CHECKPOINT_FILENAME)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=out_dir,
            prefix=".lazarus_cp_",
            suffix=".tmp",
            delete=False,
        ) as f:
            tmp = f.name
            json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
        try:
            os.chmod(tmp, 0o644)
        except OSError:
            pass
        os.replace(tmp, cp)
        tmp = ""
    except OSError:
        pass
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass


def load_disk_checkpoint(out_dir: str, dev: str):
    if not out_dir:
        return None
    for cp_name in LEGACY_CHECKPOINT_FILENAMES:
        cp = os.path.join(out_dir, cp_name)
        if not os.path.isfile(cp):
            continue
        try:
            with open(cp, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("device") == dev and data.get("offset", 0) > 0:
                return data
        except Exception:
            continue
    return None


def load_phone_checkpoint(out_dir: str, kind: str = "", mtp_name: str = "", device: str = ""):
    """Load resume checkpoint for Windows WPD/MTP or Linux MTP phone recovery."""
    if not out_dir:
        return None
    accepted_kinds = {kind} if kind else {"win_mtp", "phone_mtp", "phone"}
    if kind in ("phone", "phone_mtp"):
        accepted_kinds = {"phone", "phone_mtp"}
    for cp_name in LEGACY_CHECKPOINT_FILENAMES:
        cp = os.path.join(out_dir, cp_name)
        if not os.path.isfile(cp):
            continue
        try:
            with open(cp, "r", encoding="utf-8") as f:
                data = json.load(f)
            cp_kind = data.get("kind")
            if cp_kind not in accepted_kinds:
                continue
            if mtp_name and data.get("mtp_name") and data.get("mtp_name") != mtp_name:
                continue
            if (
                not mtp_name
                and device
                and data.get("device")
                and cp_kind in ("phone", "phone_mtp")
                and os.path.basename(data.get("device", "")) != os.path.basename(device)
            ):
                continue
            if (
                data.get("done_files")
                or data.get("done_dirs")
                or data.get("blocked_items")
                or data.get("found_count", 0) > 0
            ):
                return data
        except Exception:
            continue
    return None


def clear_checkpoint(out_dir: str):
    if not out_dir:
        return
    for cp_name in LEGACY_CHECKPOINT_FILENAMES:
        try:
            cp = os.path.join(out_dir, cp_name)
            if os.path.isfile(cp):
                os.remove(cp)
        except OSError:
            pass


class ThrottledCheckpoint:
    """Rate-limited atomic checkpoint writer to prevent O(N^2) JSON rewrite storms."""

    def __init__(self, out_dir: str, min_interval_sec: float = 6.0, min_updates: int = 25):
        self.out_dir = out_dir
        self.min_interval_sec = min_interval_sec
        self.min_updates = min_updates
        self._lock = threading.Lock()
        self._last_flush = time.monotonic()
        self._pending = 0

    def maybe_save(self, build_payload_fn, force: bool = False):
        with self._lock:
            self._pending += 1
            now = time.monotonic()
            if not force:
                if self._pending < self.min_updates and (now - self._last_flush) < self.min_interval_sec:
                    return False
            payload = build_payload_fn()
            if not payload:
                return False
            save_checkpoint(self.out_dir, payload)
            self._last_flush = now
            self._pending = 0
            return True
