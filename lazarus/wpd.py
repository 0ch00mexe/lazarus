"""Windows Portable Devices (WPD) COM backend, fast C IStream downloader, and isolated CLI worker."""

import ctypes
import gc
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

from .classify import (
    is_junk_android_pkg,
    is_messenger_or_gallery_pkg,
    phone_dir_priority,
    strip_trashed_prefix,
)
from .constants import (
    CAMERA_TOP_DIRS,
    EXTENSIONLESS_CANDIDATE_EXTS,
    HANDLED_ANDROID_ROOTS,
    HARD_SKIP_DIRS,
    MEDIA_DIR_RE,
    MEDIA_TOP_DIRS,
    MESSENGER_TOP_DIRS,
    SKIP_FILE_NAMES,
    VIDEO_EXTS,
)

_WPD_LOAD_LOCK = threading.Lock()
_WPD_MOD_CACHED = False
_WPD_MOD_OBJ = None
_WPD_LOAD_ERROR = ""
_WPD_LAST_ERROR = ""

_WPD_RES_DEFAULT_CANDIDATES = None
_WPD_GETSTREAM_WINNER = None
_WPD_ISTREAM_READ_PROTO = None


def get_wpd_errors() -> tuple:
    return _WPD_LOAD_ERROR, _WPD_LAST_ERROR


def set_wpd_last_error(msg: str):
    global _WPD_LAST_ERROR
    _WPD_LAST_ERROR = msg or ""


def _win_com_init() -> bool:
    try:
        ole32 = ctypes.windll.ole32
        hr = ole32.CoInitializeEx(None, 2)  # STA first to match comtypes/WPD
        if hr in (0, 1):
            return True
        if hr == -2147417850:  # RPC_E_CHANGED_MODE
            return False
        hr2 = ole32.CoInitializeEx(None, 0)
        return hr2 in (0, 1)
    except Exception:
        return False


def _win_com_uninit(should_uninit: bool):
    if not should_uninit:
        return
    if threading.current_thread() is threading.main_thread():
        return
    try:
        ctypes.windll.ole32.CoUninitialize()
    except Exception:
        pass


def wpd_com_init() -> bool:
    if not sys.platform.startswith("win"):
        return False
    try:
        import comtypes
        comtypes.CoInitialize()
        return True
    except Exception:
        return _win_com_init()


def wpd_com_uninit(should_uninit: bool):
    if not should_uninit:
        return
    if (
        threading.current_thread() is threading.main_thread()
        and "--wpd-worker" not in sys.argv
        and "--check-wpd" not in sys.argv
    ):
        return
    try:
        import comtypes
        comtypes.CoUninitialize()
        return
    except Exception:
        pass
    _win_com_uninit(should_uninit)


class WinHandleProc:
    """Minimal Popen-compatible wrapper around a Win32 PROCESS_INFORMATION handle."""

    def __init__(self, h_process, h_thread, pid: int = 0):
        self._h_process = h_process
        self._h_thread = h_thread
        self.pid = int(pid or 0)
        self.returncode = None
        if h_thread:
            try:
                ctypes.windll.kernel32.CloseHandle(h_thread)
            except Exception:
                pass
            self._h_thread = None

    def poll(self):
        if self.returncode is not None:
            return self.returncode
        if not self._h_process:
            self.returncode = 0
            return 0
        res = ctypes.windll.kernel32.WaitForSingleObject(self._h_process, 0)
        if res == 0x00000102:  # WAIT_TIMEOUT
            return None
        if res == 0xFFFFFFFF:  # WAIT_FAILED
            self.returncode = -1
            return self.returncode
        exit_code = ctypes.c_ulong(0)
        ctypes.windll.kernel32.GetExitCodeProcess(self._h_process, ctypes.byref(exit_code))
        self.returncode = int(exit_code.value)
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is not None:
            return self.returncode
        if not self._h_process:
            self.returncode = 0
            return 0
        ms = 0xFFFFFFFF if timeout is None else max(0, int(timeout * 1000))
        res = ctypes.windll.kernel32.WaitForSingleObject(self._h_process, ms)
        if res == 0x00000102:
            raise subprocess.TimeoutExpired(cmd="win_handle_proc", timeout=timeout)
        return self.poll()

    def terminate(self):
        if self._h_process:
            try:
                ctypes.windll.kernel32.TerminateProcess(self._h_process, 1)
            except Exception:
                pass

    def kill(self):
        self.terminate()

    def close(self):
        if self._h_process:
            try:
                ctypes.windll.kernel32.CloseHandle(self._h_process)
            except Exception:
                pass
            self._h_process = None

    def __del__(self):
        self.close()


def spawn_wpd_worker_process(cfg_file: str):
    """Spawn an isolated, hard-killable WPD worker subprocess (zero console window)."""
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "--wpd-worker", cfg_file]
    else:
        cmd = [sys.executable, "-m", "lazarus", "--wpd-worker", cfg_file]
    kwargs = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if sys.platform.startswith("win"):
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        kwargs["startupinfo"] = si
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen(cmd, **kwargs)


def spawn_windows_mtp_powershell(ps_file: str, ps_cfg: str = ""):
    """Launch hidden PowerShell for Shell.Application MTP fallback (de-elevating if Admin)."""
    from .utils import get_win_system_exe, is_admin

    ps_exe = get_win_system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
    if not ps_exe:
        raise FileNotFoundError("System32 PowerShell executable not found")
    ps_args = [
        ps_exe,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-WindowStyle",
        "Hidden",
        "-File",
        ps_file,
    ]
    if ps_cfg:
        ps_args.append(ps_cfg)
    cmdline = subprocess.list2cmdline(ps_args)

    if sys.platform.startswith("win") and is_admin():
        try:
            from ctypes import wintypes

            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            advapi32 = ctypes.windll.advapi32

            class STARTUPINFOW(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("lpReserved", wintypes.LPWSTR),
                    ("lpDesktop", wintypes.LPWSTR),
                    ("lpTitle", wintypes.LPWSTR),
                    ("dwX", wintypes.DWORD),
                    ("dwY", wintypes.DWORD),
                    ("dwXSize", wintypes.DWORD),
                    ("dwYSize", wintypes.DWORD),
                    ("dwXCountChars", wintypes.DWORD),
                    ("dwYCountChars", wintypes.DWORD),
                    ("dwFillAttribute", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD),
                    ("wShowWindow", wintypes.WORD),
                    ("cbReserved2", wintypes.WORD),
                    ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
                    ("hStdInput", wintypes.HANDLE),
                    ("hStdOutput", wintypes.HANDLE),
                    ("hStdError", wintypes.HANDLE),
                ]

            class PROCESS_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("hProcess", wintypes.HANDLE),
                    ("hThread", wintypes.HANDLE),
                    ("dwProcessId", wintypes.DWORD),
                    ("dwThreadId", wintypes.DWORD),
                ]

            hwnd_shell = user32.GetShellWindow()
            if hwnd_shell:
                shell_pid = wintypes.DWORD(0)
                user32.GetWindowThreadProcessId(hwnd_shell, ctypes.byref(shell_pid))
                if shell_pid.value:
                    h_shell_proc = kernel32.OpenProcess(0x0400, False, shell_pid.value)
                    if h_shell_proc:
                        h_shell_tok = wintypes.HANDLE()
                        try:
                            if advapi32.OpenProcessToken(h_shell_proc, 0x0002, ctypes.byref(h_shell_tok)):
                                h_primary_tok = wintypes.HANDLE()
                                try:
                                    if advapi32.DuplicateTokenEx(
                                        h_shell_tok, 0x02000000, None, 2, 1, ctypes.byref(h_primary_tok)
                                    ):
                                        si = STARTUPINFOW()
                                        si.cb = ctypes.sizeof(STARTUPINFOW)
                                        si.dwFlags = 0x00000001
                                        si.wShowWindow = 0
                                        pi = PROCESS_INFORMATION()
                                        try:
                                            ok = advapi32.CreateProcessWithTokenW(
                                                h_primary_tok, 0, ps_exe,
                                                ctypes.create_unicode_buffer(cmdline),
                                                0x08000000, None, None,
                                                ctypes.byref(si), ctypes.byref(pi),
                                            )
                                            if ok and pi.hProcess:
                                                return WinHandleProc(pi.hProcess, pi.hThread, pi.dwProcessId)
                                        finally:
                                            kernel32.CloseHandle(h_primary_tok)
                                finally:
                                    kernel32.CloseHandle(h_shell_tok)
                        finally:
                            kernel32.CloseHandle(h_shell_proc)
        except Exception:
            pass

    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    return subprocess.Popen(
        ps_args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        startupinfo=si,
        creationflags=0x08000000,
    )


def _fill_pkey_guid(pkey_obj, guid_str: str) -> bool:
    try:
        from comtypes import GUID
        g = GUID(guid_str)
        try:
            pkey_obj.fmtid = g
            return True
        except Exception:
            if ctypes.sizeof(pkey_obj.fmtid) == ctypes.sizeof(g):
                ctypes.memmove(ctypes.byref(pkey_obj.fmtid), ctypes.byref(g), ctypes.sizeof(g))
                return True
    except Exception:
        pass
    try:
        import uuid
        raw = uuid.UUID(guid_str).bytes_le
        if ctypes.sizeof(pkey_obj.fmtid) == 16:
            buf = (ctypes.c_ubyte * 16)(*raw)
            ctypes.memmove(ctypes.byref(pkey_obj.fmtid), buf, 16)
            return True
    except Exception:
        pass
    return False


def _get_wpd_resource_default_candidates(win_access=None) -> list:
    global _WPD_RES_DEFAULT_CANDIDATES
    if _WPD_RES_DEFAULT_CANDIDATES and win_access is None:
        return _WPD_RES_DEFAULT_CANDIDATES

    cands = []
    if win_access is not None:
        for attr in ("WPD_RESOURCE_DEFAULT", "_WPD_RESOURCE_DEFAULT"):
            existing = getattr(win_access, attr, None)
            if existing is not None:
                cands.append(existing)

    for mod_name in ("comtypes.gen.PortableDeviceApiLib", "comtypes.gen.PortableDeviceTypesLib"):
        try:
            m = importlib.import_module(mod_name)
            pkey_cls = getattr(m, "_tagpropertykey", None)
            if pkey_cls is not None:
                key = pkey_cls()
                if _fill_pkey_guid(key, "{E81E79BE-34F0-41BF-B53F-F1A06AE87842}"):
                    key.pid = 0
                    cands.append(key)
        except Exception:
            pass

    if cands:
        _WPD_RES_DEFAULT_CANDIDATES = cands
    return cands


def _get_istream_read_proto():
    global _WPD_ISTREAM_READ_PROTO
    if _WPD_ISTREAM_READ_PROTO is not None:
        return _WPD_ISTREAM_READ_PROTO
    if not sys.platform.startswith("win") or not hasattr(ctypes, "WINFUNCTYPE"):
        return None
    _WPD_ISTREAM_READ_PROTO = ctypes.WINFUNCTYPE(
        ctypes.c_long,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong),
    )
    return _WPD_ISTREAM_READ_PROTO


def _find_wpd_content_iface(obj):
    if obj is None:
        return None
    try:
        if callable(getattr(obj, "Transfer", None)):
            return obj
    except Exception:
        pass
    checked = set()
    queue_objs = [obj]
    for _ in range(4):
        next_objs = []
        for cur in queue_objs:
            if cur is None or id(cur) in checked:
                continue
            checked.add(id(cur))
            seen_sub = set()
            candidates = []
            for attr in (
                "content", "_content", "pdc", "_pdc", "device_content", "_device_content",
                "dev", "_dev", "device", "_device", "parent", "_parent", "port_dev", "_port_dev",
                "portable_device", "_portable_device", "win_dev", "_win_dev",
            ):
                try:
                    v = getattr(cur, attr, None)
                    if v is not None and id(v) not in seen_sub:
                        seen_sub.add(id(v))
                        candidates.append(v)
                except Exception:
                    pass
            try:
                for v in vars(cur).values():
                    if v is not None and not isinstance(v, (str, bytes, int, float, bool)) and id(v) not in seen_sub:
                        seen_sub.add(id(v))
                        candidates.append(v)
            except Exception:
                pass
            for sub in candidates:
                try:
                    if callable(getattr(sub, "Transfer", None)):
                        return sub
                except Exception:
                    pass
                try:
                    c_fn = getattr(sub, "Content", None)
                    if callable(c_fn):
                        c_obj = c_fn()
                        if callable(getattr(c_obj, "Transfer", None)):
                            return c_obj
                except Exception:
                    pass
                next_objs.append(sub)
        queue_objs = next_objs
    return None


def _find_wpd_object_id(item) -> str:
    if item is None:
        return ""
    for attr in (
        "object_id", "_object_id", "content_id", "_content_id",
        "objectID", "_objectID", "obj_id", "_obj_id", "objectid", "_objectid", "id", "_id",
    ):
        try:
            val = getattr(item, attr, None)
            if isinstance(val, str) and val and "/" not in val and "\\" not in val:
                return val
        except Exception:
            pass
    try:
        for k, val in vars(item).items():
            kl = str(k).lower()
            if "id" in kl and not any(bad in kl for bad in ("parent", "device", "dev", "serial", "storage")):
                if isinstance(val, str) and val and "/" not in val and "\\" not in val:
                    return val
    except Exception:
        pass
    return ""


def _invoke_wpd_get_stream(resources, obj_id: str, key_cands: list):
    """Call IPortableDeviceResources::GetStream across comtypes marshaling variants."""
    global _WPD_GETSTREAM_WINNER

    def _try_call(k, mode_idx: int):
        opt_u = ctypes.c_ulong(0)
        if mode_idx == 0:
            res = resources.GetStream(obj_id, k, 0, ctypes.byref(opt_u))
        elif mode_idx == 1:
            res = resources.GetStream(obj_id, ctypes.byref(k), 0, ctypes.byref(opt_u))
        elif mode_idx == 2:
            res = resources.GetStream(obj_id, ctypes.pointer(k), 0, ctypes.pointer(opt_u))
        elif mode_idx == 3:
            res = resources.GetStream(obj_id, k, 0, opt_u)
        elif mode_idx == 4:
            res = resources.GetStream(obj_id, ctypes.byref(k), 0, opt_u)
        else:
            res = resources.GetStream(obj_id, k, 0, 0)
        return res, int(opt_u.value)

    if _WPD_GETSTREAM_WINNER is not None:
        ki, mi = _WPD_GETSTREAM_WINNER
        if ki < len(key_cands):
            try:
                return _try_call(key_cands[ki], mi), ""
            except Exception as exc:
                if not isinstance(exc, (ctypes.ArgumentError, TypeError)):
                    return (None, 0), f"GetStream: {type(exc).__name__}: {exc}"[:120]

    last_err = ""
    for ki, k in enumerate(key_cands):
        for mi in range(6):
            try:
                out = _try_call(k, mi)
                _WPD_GETSTREAM_WINNER = (ki, mi)
                return out, ""
            except Exception as exc:
                last_err = f"GetStream[k{ki}/m{mi}]: {type(exc).__name__}: {exc}"[:140]
                if mi == 5:
                    continue
                if not isinstance(exc, (ctypes.ArgumentError, TypeError)):
                    return (None, 0), last_err
    return (None, 0), last_err or "GetStream_failed"


def _wpd_fast_download_stream(
    content_iface,
    obj_id: str,
    dest_path: str,
    expected_size: int = 0,
    win_access=None,
    should_stop_fn=None,
) -> tuple:
    """Fast C ISequentialStream::Read downloader (~20-40 MB/s).

    Fixes v8.0.7 issues:
      - Properly reports 'stopped' & cleans up partial dest_path on cancel/error
      - Removes redundant wf.flush() on every 256 KB read
    """
    read_proto = _get_istream_read_proto()
    key_cands = _get_wpd_resource_default_candidates(win_access)
    if read_proto is None or not key_cands or content_iface is None or not obj_id:
        return False, 0, "fast_unavailable"

    resources = None
    stream_obj = None
    total_written = 0

    def _cleanup_partial():
        try:
            if os.path.exists(dest_path):
                os.remove(dest_path)
        except OSError:
            pass

    try:
        resources = content_iface.Transfer()
        if resources is None:
            return False, 0, "transfer_none"

        (res, opt_from_ref), gs_err = _invoke_wpd_get_stream(resources, obj_id, key_cands)
        if res is None:
            return False, 0, gs_err

        opt_buf = opt_from_ref if opt_from_ref > 0 else 262144
        if isinstance(res, tuple):
            for elem in res:
                if isinstance(elem, int):
                    if elem > 0:
                        opt_buf = int(elem)
                elif isinstance(elem, ctypes.c_ulong):
                    if int(elem.value) > 0:
                        opt_buf = int(elem.value)
                elif elem is not None:
                    stream_obj = elem
        else:
            stream_obj = res

        if stream_obj is None:
            return False, 0, "stream_none"

        # QueryInterface to ISequentialStream when available to guarantee vtable slot #3
        try:
            import comtypes.stream
            qi = getattr(stream_obj, "QueryInterface", None)
            if callable(qi) and hasattr(comtypes.stream, "ISequentialStream"):
                stream_obj = qi(comtypes.stream.ISequentialStream)
        except Exception:
            pass

        raw_ptr = ctypes.cast(stream_obj, ctypes.c_void_p)
        if not raw_ptr.value:
            return False, 0, "stream_null"

        vtable_ptr = ctypes.cast(raw_ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
        read_addr = vtable_ptr[3]
        if not read_addr:
            return False, 0, "vtable_read_null"

        read_fn = read_proto(read_addr)
        chunk_size = max(262144, min(1024 * 1024, opt_buf if opt_buf > 0 else 262144))
        buf = ctypes.create_string_buffer(chunk_size)
        buf_view = memoryview(buf)
        max_allowed = (
            max(expected_size + 8 * 1024 * 1024, int(expected_size * 1.35))
            if expected_size > 0
            else 0
        )

        stopped = False
        err_msg = ""
        with open(dest_path, "wb", buffering=1024 * 1024) as wf:
            while True:
                if should_stop_fn is not None and should_stop_fn():
                    stopped = True
                    break
                cb_read = ctypes.c_ulong(0)
                hr = read_fn(raw_ptr, buf, chunk_size, ctypes.byref(cb_read))
                if hr < 0:
                    err_msg = f"IStream::Read HRESULT=0x{hr & 0xFFFFFFFF:08X}"
                    break
                n = int(cb_read.value)
                if n == 0:
                    break
                if n > chunk_size:
                    n = chunk_size
                wf.write(buf_view[:n])
                total_written += n
                if max_allowed > 0 and total_written > max_allowed:
                    err_msg = f"runaway_stream:{total_written}"
                    break
                if hr == 1:  # S_FALSE = EOF
                    break

        if stopped:
            _cleanup_partial()
            return True, 0, "stopped"
        if err_msg:
            _cleanup_partial()
            return True, total_written, err_msg
        return True, total_written, ""
    except Exception as exc:
        _cleanup_partial()
        return (total_written > 0), total_written, f"{type(exc).__name__}: {exc}"[:140]
    finally:
        if stream_obj is not None:
            try:
                del stream_obj
            except Exception:
                pass
        if resources is not None:
            try:
                del resources
            except Exception:
                pass


def load_win_wpd_module():
    global _WPD_MOD_CACHED, _WPD_MOD_OBJ, _WPD_LOAD_ERROR
    if not sys.platform.startswith("win"):
        return None
    if _WPD_MOD_CACHED:
        return _WPD_MOD_OBJ
    with _WPD_LOAD_LOCK:
        if _WPD_MOD_CACHED:
            return _WPD_MOD_OBJ

        err_msgs = []
        # Path 1: Pre-bundled comtypes.gen inside frozen .exe
        try:
            import comtypes  # noqa: F401
            import comtypes.client  # noqa: F401
            import comtypes.gen.PortableDeviceApiLib  # noqa: F401
            import comtypes.gen.PortableDeviceTypesLib  # noqa: F401
            from mtp import win_access
            if callable(getattr(win_access, "get_portable_devices", None)):
                _WPD_MOD_OBJ = win_access
                _WPD_LOAD_ERROR = ""
                _WPD_MOD_CACHED = True
                return _WPD_MOD_OBJ
            err_msgs.append("mtp.win_access missing get_portable_devices")
        except Exception as exc1:
            err_msgs.append(f"prebundled: {type(exc1).__name__}: {exc1}")

        # Path 2: Runtime generation into a protected directory (never prepend to sys.path!)
        try:
            from .utils import is_admin
            if is_admin():
                prog_data = os.environ.get("ProgramData")
                base_cache = prog_data if prog_data and os.path.isdir(prog_data) else tempfile.mkdtemp(prefix="lazarus_wpd_")
            else:
                base_cache = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
            gen_dir = os.path.join(base_cache, "Lazarus", "wpd_gen")
            os.makedirs(gen_dir, exist_ok=True)
            import comtypes
            import comtypes.client
            comtypes.client.gen_dir = gen_dir
            try:
                import comtypes.gen
                if hasattr(comtypes.gen, "__path__") and gen_dir not in comtypes.gen.__path__:
                    comtypes.gen.__path__.append(gen_dir)
                spec = getattr(comtypes.gen, "__spec__", None)
                if spec is not None and getattr(spec, "submodule_search_locations", None) is not None:
                    if gen_dir not in spec.submodule_search_locations:
                        spec.submodule_search_locations.append(gen_dir)
            except Exception:
                pass
            if gen_dir not in sys.path:
                sys.path.append(gen_dir)
            importlib.invalidate_caches()
            co = wpd_com_init()
            try:
                comtypes.client.GetModule("PortableDeviceApi.dll")
                comtypes.client.GetModule("PortableDeviceTypes.dll")
            finally:
                wpd_com_uninit(co)
            importlib.invalidate_caches()
            sys.modules.pop("mtp.win_access", None)
            from mtp import win_access
            if callable(getattr(win_access, "get_portable_devices", None)):
                _WPD_MOD_OBJ = win_access
                _WPD_LOAD_ERROR = ""
            else:
                _WPD_MOD_OBJ = None
                err_msgs.append("runtime: mtp.win_access missing get_portable_devices")
        except Exception as exc2:
            _WPD_MOD_OBJ = None
            err_msgs.append(f"runtime: {type(exc2).__name__}: {exc2}")

        if _WPD_MOD_OBJ is None:
            _WPD_LOAD_ERROR = " | ".join(err_msgs)
        _WPD_MOD_CACHED = True
        return _WPD_MOD_OBJ


def find_wpd_devices_sync():
    """Enumerate Windows WPD devices synchronously.

    Returns list of dicts (possibly empty `[]` if 0 phones connected),
    or `None` ONLY if WPD backend failed/unavailable.
    """
    win_access = load_win_wpd_module()
    if win_access is None:
        return None
    co = wpd_com_init()
    try:
        devs = win_access.get_portable_devices() or []
        out = []
        seen = set()
        for d in devs:
            try:
                name = (getattr(d, "name", None) or getattr(d, "description", None) or "Android / MTP").strip()
                dev_id = (getattr(d, "devicename", None) or getattr(d, "serialnumber", None) or name).strip()
                if dev_id and dev_id not in seen:
                    seen.add(dev_id)
                    out.append({"name": name, "path": dev_id, "type": "WPD"})
            finally:
                close_fn = getattr(d, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass
        return out
    except Exception:
        return None
    finally:
        wpd_com_uninit(co)


def dismiss_win_mtp_error_popups(stop_evt: threading.Event):
    """Gently close Windows Explorer MTP error dialogs during PowerShell CopyHere fallback.

    Fixes v8.0.7 issues:
      - Polls at 4 Hz (250 ms) instead of 40 Hz (25 ms)
      - Reuses ctypes callback outside the loop
      - Only dismisses MTP error/device-unreachable popups, never hides unrelated Explorer copy dialogs
    """
    if not sys.platform.startswith("win"):
        return
    try:
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        error_tokens = (
            "0x800700aa", "0x8007001f", "0x80070102", "0x802a",
            "занят", "in use", "unreachable", "недоступно", "перестало отвечать",
            "stopped responding", "не удалось скопировать", "cannot copy",
        )
        txt_buf = ctypes.create_unicode_buffer(512)
        cls_buf = ctypes.create_unicode_buffer(64)

        def _enum_cb(hwnd, _lparam):
            if not user32.IsWindowVisible(hwnd):
                return True
            user32.GetClassNameW(hwnd, cls_buf, 64)
            if cls_buf.value != "#32770":
                return True
            user32.GetWindowTextW(hwnd, txt_buf, 512)
            title = txt_buf.value.lower()
            if any(tok in title for tok in error_tokens):
                user32.PostMessageW(hwnd, 0x0111, 2, 0)  # IDCANCEL
                user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
            return True

        cb_ref = WNDENUMPROC(_enum_cb)
        while not stop_evt.is_set():
            try:
                user32.EnumWindows(cb_ref, 0)
            except Exception:
                pass
            stop_evt.wait(0.25)
    except Exception:
        pass


def run_cli_wpd_worker(cfg_file: str) -> int:
    """Isolated native Windows WPD child worker (`--wpd-worker`).

    Fixes v8.0.7 bottlenecks:
      - Keeps events_file open with a single handle (no open/close AV storm per event)
      - Sorts photos & smaller files first (matches Linux behavior)
      - Single unreadable directory is skipped cleanly instead of triggering WPD_DISCONNECTED x60
      - Proper extensionless dedup & SKIP_FAIL emission when download method missing
      - Smarter session rotation threshold (400 files / 600s default instead of 60 files)
    """
    try:
        with open(cfg_file, "r", encoding="utf-8-sig") as cf:
            cfg = json.load(cf)
    except Exception:
        return 2

    target_path = str(cfg.get("targetPath") or "")
    target_name = str(cfg.get("targetName") or "")
    stage_root = str(cfg.get("stageRoot") or "")
    stop_file = str(cfg.get("stopFile") or "")
    pause_file = str(cfg.get("pauseFile") or "")
    events_file = str(cfg.get("eventsFile") or "")
    allowed_exts = {str(e).lower() for e in (cfg.get("allowedExts") or []) if e}
    skip_low = {str(s).lower() for s in (cfg.get("skipItems") or []) if s}
    done_dirs_low = {str(d).lower() for d in (cfg.get("doneDirs") or []) if d}
    existing_ns_low = {str(ns).lower() for ns in (cfg.get("existingNS") or []) if ns}
    zones = cfg.get("zones") or {"messengers": True, "camera": True, "media": True, "other_android": True}
    max_files_per_session = int(cfg.get("maxFilesPerSession") or 400)
    max_session_sec = float(cfg.get("maxSessionSec") or 600.0)

    ev_fh = None
    if events_file:
        try:
            os.makedirs(os.path.dirname(events_file) or ".", exist_ok=True)
            ev_fh = open(events_file, "a", encoding="utf-8", buffering=1)
        except OSError:
            ev_fh = None

    def emit(obj: dict):
        if ev_fh is None:
            return
        try:
            ev_fh.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
            ev_fh.flush()
        except OSError:
            pass

    def should_stop() -> bool:
        return bool(stop_file and os.path.exists(stop_file))

    def wait_if_paused():
        while pause_file and os.path.exists(pause_file) and not should_stop():
            time.sleep(0.25)

    def safe_attr(obj, name: str, default=None):
        try:
            return getattr(obj, name, default)
        except Exception:
            return default

    def extract_children(node, raise_on_err: bool = False):
        if node is None:
            return []
        if isinstance(node, (list, tuple)):
            return list(node)
        gc_fn = safe_attr(node, "get_children", None)
        if callable(gc_fn):
            try:
                res = gc_fn()
                return list(res) if res else []
            except Exception:
                if raise_on_err:
                    raise
                return []
        ch_attr = safe_attr(node, "children", None)
        if callable(ch_attr):
            try:
                res = ch_attr()
                return list(res) if res else []
            except Exception:
                if raise_on_err:
                    raise
                return []
        if isinstance(ch_attr, (list, tuple)):
            return list(ch_attr)
        return []

    def get_storages(dev_obj):
        if dev_obj is None:
            return []
        for attempt in range(2):
            try:
                get_c = safe_attr(dev_obj, "get_content", None)
                if callable(get_c):
                    ch = extract_children(get_c())
                    if ch:
                        return ch
            except Exception:
                pass
            try:
                ch2 = extract_children(dev_obj)
                if ch2:
                    return ch2
            except Exception:
                pass
            open_fn = safe_attr(dev_obj, "open", None)
            if attempt == 0 and callable(open_fn):
                try:
                    open_fn()
                except Exception:
                    pass
            else:
                break
        return []

    def is_wpd_dir(item, depth: int) -> bool:
        if depth == 0:
            return True
        ct = safe_attr(item, "content_type", None)
        if ct in (0, 1):
            return True
        ct_s = str(ct or "").lower()
        if any(k in ct_s for k in ("folder", "functional", "storage", "device")):
            return True
        if "file" in ct_s:
            return False
        return (
            safe_attr(item, "size", 0) == 0
            and callable(safe_attr(item, "get_children", None))
            and ("." not in str(safe_attr(item, "name", "") or ""))
        )

    co_init = False
    dev = None
    try:
        win_access = load_win_wpd_module()
        if win_access is None:
            emit({"t": "WPD_IMPORT_FAIL", "err": _WPD_LOAD_ERROR or "mtp.win_access unavailable"})
            return 2

        co_init = wpd_com_init()
        devs = win_access.get_portable_devices() or []
        if not devs:
            emit({"t": "WPD_NOT_FOUND", "err": "get_portable_devices returned empty"})
            return 0

        preferred = []
        others = []
        for d in devs:
            d_id = str(safe_attr(d, "devicename", "") or safe_attr(d, "serialnumber", "") or "")
            d_name = str(safe_attr(d, "name", "") or "")
            d_desc = str(safe_attr(d, "description", "") or "")
            is_match = False
            if target_path and d_id and (
                d_id == target_path or d_id.lower() in target_path.lower() or target_path.lower() in d_id.lower()
            ):
                is_match = True
            elif target_name and (
                d_name == target_name
                or (d_name and d_name.lower() in target_name.lower())
                or (d_desc and d_desc.lower() in target_name.lower())
            ):
                is_match = True
            (preferred if is_match else others).append(d)

        # Avoid silently scanning the wrong phone when target was specified and matched a device
        candidates = preferred if preferred else (others if len(others) == 1 or not (target_path or target_name) else [])
        top_children = []
        for cand in candidates:
            ch = get_storages(cand)
            if ch:
                dev = cand
                top_children = ch
                break

        for d in devs:
            if d is not dev:
                close_fn = safe_attr(d, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass

        if not top_children:
            emit({"t": "WPD_EMPTY", "err": f"devices={len(devs)} but target storage locked/empty"})
            return 0

        os.makedirs(stage_root, exist_ok=True)
        dev_label = str(safe_attr(dev, "name", "") or target_name or "WPD")
        dev_content_iface = _find_wpd_content_iface(dev)
        if dev_content_iface is None and top_children:
            dev_content_iface = _find_wpd_content_iface(top_children[0])
        fast_stream_disabled = False
        emit({
            "t": "WPD_READY",
            "dev": dev_label,
            "storages": len(top_children),
            "fast_iface": bool(dev_content_iface is not None),
        })

        dirs_done = 0
        skipped_done_dirs = 0
        root_dirs_total = 0
        items_seen = 0
        files_downloaded = 0
        dl_seq = 0
        consecutive_errors = 0
        disconnected = False
        rotate_requested = False
        session_start_ts = time.monotonic()
        last_hb_ts = session_start_ts

        def walk_wpd(node, rel_path: str, depth: int, allow_cache: bool = True) -> bool:
            nonlocal dirs_done, skipped_done_dirs, items_seen, files_downloaded, dl_seq
            nonlocal consecutive_errors, disconnected, rotate_requested, last_hb_ts, fast_stream_disabled
            if depth > 14 or should_stop() or disconnected or rotate_requested:
                return False
            wait_if_paused()
            if should_stop() or rotate_requested:
                return False
            rel_low = rel_path.lower()
            if rel_low in done_dirs_low or rel_low in skip_low:
                skipped_done_dirs += 1
                return True

            dirs_done += 1
            emit({"t": "DIR", "rel": rel_path})
            last_hb_ts = time.monotonic()

            children = None
            last_list_exc = None
            for list_try in range(2):
                try:
                    children = extract_children(node, raise_on_err=True)
                    last_list_exc = None
                    break
                except Exception as exc:
                    last_list_exc = exc
                    if list_try == 0 and not should_stop():
                        time.sleep(0.5)
            if last_list_exc is not None:
                consecutive_errors += 1
                # Single unreadable folder (e.g. Android 11+ restricted dir) -> skip cleanly!
                if consecutive_errors >= 6:
                    disconnected = True
                    emit({"t": "WPD_DISCONNECTED", "err": f"list_dir: {type(last_list_exc).__name__}"})
                    return False
                emit({"t": "SKIP_FAIL", "key": rel_path, "err": f"list_dir: {type(last_list_exc).__name__}"})
                return True
            consecutive_errors = 0

            if not children:
                if depth >= 3 and not disconnected and not should_stop():
                    done_dirs_low.add(rel_low)
                    emit({"t": "DONE_DIR", "rel": rel_path})
                return True

            file_items = []
            dir_items = []
            for idx_c, item in enumerate(children):
                if should_stop() or disconnected:
                    return False
                if idx_c > 0 and idx_c % 60 == 0:
                    now_c = time.monotonic()
                    if (now_c - last_hb_ts) >= 1.5:
                        emit({"t": "HB", "seen": items_seen, "rel": rel_path})
                        last_hb_ts = now_c
                iname = str(safe_attr(item, "name", "") or "").strip()
                if not iname:
                    continue
                ilow = iname.lower()
                if is_wpd_dir(item, depth + 1):
                    if ilow in HARD_SKIP_DIRS:
                        continue
                    if (not allow_cache) and ilow == "cache":
                        continue
                    dir_items.append((iname, item))
                else:
                    raw_sz = safe_attr(item, "size", None)
                    try:
                        sz_est = int(raw_sz or 0)
                    except Exception:
                        sz_est = 0
                    file_items.append((iname, item, sz_est, raw_sz is not None))

            dir_items.sort(key=lambda pair: phone_dir_priority(pair[0], rel_path))
            # Sort photos & smaller files first, giant videos last
            file_items.sort(
                key=lambda tup: (
                    1 if os.path.splitext(tup[0].lower())[1] in VIDEO_EXTS else 0,
                    tup[2],
                )
            )

            for iname, item, fsize_est, has_raw_size in file_items:
                if should_stop() or disconnected or rotate_requested:
                    return False
                wait_if_paused()
                if should_stop() or rotate_requested:
                    return False

                items_seen += 1
                now_f = time.monotonic()
                if items_seen % 20 == 0 or (now_f - last_hb_ts) >= 2.0:
                    emit({"t": "HB", "seen": items_seen, "rel": rel_path})
                    last_hb_ts = now_f

                low = iname.lower()
                if low in SKIP_FILE_NAMES:
                    continue

                item_key = f"{rel_path}/{iname}"
                item_low = item_key.lower()
                if item_low in skip_low:
                    continue

                ext = os.path.splitext(low)[1]
                is_special = ("thumbdata" in low) or low.startswith(".trashed-")
                want = is_special or (bool(ext) and ext in allowed_exts) or ((not ext) and bool(MEDIA_DIR_RE.search(rel_path)))
                if not want:
                    continue

                if has_raw_size and fsize_est == 0 and not is_special:
                    continue

                clean_low = strip_trashed_prefix(low)
                if fsize_est > 0 and not is_special:
                    already = f"{clean_low}|{fsize_est}" in existing_ns_low
                    if (not already) and ("." not in clean_low):
                        already = any(
                            f"{clean_low}{ce}|{fsize_est}" in existing_ns_low
                            for ce in EXTENSIONLESS_CANDIDATE_EXTS
                        )
                    if already:
                        skip_low.add(item_low)
                        emit({"t": "SKIP_DONE", "key": item_key})
                        continue

                dl_seq += 1
                safe_tmp = re.sub(r'[<>:"/\\|?*]', "_", iname)[:80] or f"item_{dl_seq}"
                tmp_path = os.path.join(stage_root, f"wpd_{dl_seq}_{safe_tmp}")

                item_content_iface = None if fast_stream_disabled else (_find_wpd_content_iface(item) or dev_content_iface)
                item_obj_id = "" if fast_stream_disabled else _find_wpd_object_id(item)
                use_fast_try = bool(
                    (not fast_stream_disabled)
                    and sys.platform.startswith("win")
                    and item_content_iface is not None
                    and item_obj_id
                )
                emit({
                    "t": "TRY",
                    "key": item_key,
                    "name": iname,
                    "size": fsize_est,
                    "tmp": tmp_path,
                    "fast": use_fast_try,
                })

                dl_err = ""
                fast_handled = False
                if use_fast_try:
                    used_fast, written_b, fast_err = _wpd_fast_download_stream(
                        item_content_iface,
                        item_obj_id,
                        tmp_path,
                        expected_size=fsize_est,
                        win_access=win_access,
                        should_stop_fn=should_stop,
                    )
                    if used_fast and not fast_err and written_b > 0:
                        fast_handled = True
                    elif used_fast and fast_err:
                        fast_handled = True
                        dl_err = fast_err
                    else:
                        if fast_err in ("fast_unavailable", "transfer_none", "stream_none", "vtable_read_null"):
                            fast_stream_disabled = True
                        emit({"t": "MODE_FALLBACK", "err": fast_err})

                if not fast_handled:
                    try:
                        dl_fn = safe_attr(item, "download_file", None)
                        if not callable(dl_fn):
                            dl_fn = safe_attr(item, "download", None)
                        if not callable(dl_fn):
                            dl_err = "no_download_method"
                        else:
                            dl_fn(tmp_path)
                    except Exception as exc:
                        dl_err = f"{type(exc).__name__}: {exc}"[:160]

                if dl_err or (not os.path.isfile(tmp_path)) or os.path.getsize(tmp_path) == 0:
                    try:
                        if os.path.exists(tmp_path):
                            os.remove(tmp_path)
                    except OSError:
                        pass
                    if dl_err == "stopped":
                        return False
                    skip_low.add(item_low)
                    emit({"t": "SKIP_FAIL", "key": item_key, "err": dl_err or "empty file"})
                    consecutive_errors += 1
                    if consecutive_errors >= 25:
                        disconnected = True
                        emit({"t": "WPD_DISCONNECTED", "err": "25 consecutive download failures"})
                        return False
                    continue

                consecutive_errors = 0
                files_downloaded += 1
                skip_low.add(item_low)
                if fsize_est > 0 and not is_special:
                    existing_ns_low.add(f"{clean_low}|{fsize_est}")
                emit({"t": "FILE", "tmp": tmp_path, "rel": rel_path, "name": iname, "size": fsize_est})
                last_hb_ts = time.monotonic()

                # Pipeline up to 4 staged files instead of stalling synchronously on every single file
                if files_downloaded % 4 == 0:
                    wait_start = time.monotonic()
                    while os.path.exists(tmp_path) and not should_stop():
                        if (time.monotonic() - wait_start) >= 12.0:
                            break
                        time.sleep(0.02)

                if files_downloaded % 50 == 0:
                    gc.collect()

                session_elapsed = time.monotonic() - session_start_ts
                if (
                    (max_files_per_session > 0 and files_downloaded >= max_files_per_session)
                    or (max_session_sec > 0 and files_downloaded >= 10 and session_elapsed >= max_session_sec)
                ):
                    rotate_requested = True
                    emit({"t": "WPD_ROTATE", "files": files_downloaded, "sec": round(session_elapsed, 1)})
                    return False

            sub_all_ok = True
            for iname, item in dir_items:
                if should_stop() or disconnected or rotate_requested:
                    return False
                next_rel = f"{rel_path}/{iname}" if rel_path else iname
                if not walk_wpd(item, next_rel, depth + 1, allow_cache=allow_cache):
                    sub_all_ok = False

            if sub_all_ok and not should_stop() and not disconnected and not rotate_requested:
                done_dirs_low.add(rel_low)
                emit({"t": "DONE_DIR", "rel": rel_path})
            return sub_all_ok

        for st in top_children:
            if should_stop() or disconnected or rotate_requested:
                break
            st_name = str(safe_attr(st, "name", "") or "Память телефона")
            emit({"t": "HB", "seen": items_seen, "rel": st_name})
            root_entries = []
            st_exc = None
            for st_try in range(2):
                try:
                    root_entries = extract_children(st, raise_on_err=True)
                    st_exc = None
                    if root_entries:
                        break
                except Exception as exc:
                    st_exc = exc
                if st_try == 0 and not should_stop():
                    time.sleep(0.6)
            if st_exc is not None:
                disconnected = True
                emit({"t": "WPD_DISCONNECTED", "err": f"storage_root: {type(st_exc).__name__}"})
                break

            root_map = {}
            root_dirs = []
            for it in root_entries:
                nm = str(safe_attr(it, "name", "") or "").strip()
                if nm and is_wpd_dir(it, 1):
                    root_map[nm.lower()] = (nm, it)
                    root_dirs.append((nm, it))
            root_dirs_total += len(root_dirs)

            messenger_pkgs = []
            other_android_pkgs = []
            if "android" in root_map and (zones.get("messengers") or zones.get("other_android")):
                and_name, and_node = root_map["android"]
                emit({"t": "HB", "seen": items_seen, "rel": f"{st_name}/{and_name}"})
                try:
                    and_sub = extract_children(and_node, raise_on_err=True)
                except Exception:
                    and_sub = []
                for sub_it in and_sub:
                    snm = str(safe_attr(sub_it, "name", "") or "").strip()
                    if snm.lower() not in ("data", "media"):
                        continue
                    try:
                        pkgs = extract_children(sub_it, raise_on_err=True)
                    except Exception:
                        pkgs = []
                    for pkg_it in pkgs:
                        pnm = str(safe_attr(pkg_it, "name", "") or "").strip()
                        if not pnm or is_junk_android_pkg(pnm):
                            continue
                        prel = f"{st_name}/{and_name}/{snm}/{pnm}"
                        if is_messenger_or_gallery_pkg(pnm):
                            messenger_pkgs.append((pnm, pkg_it, prel))
                        else:
                            other_android_pkgs.append((pnm, pkg_it, prel))
                messenger_pkgs.sort(key=lambda x: phone_dir_priority(x[0], "android/data"))

            if zones.get("messengers"):
                for top_m in MESSENGER_TOP_DIRS:
                    if top_m in root_map and not should_stop() and not disconnected and not rotate_requested:
                        nm, node = root_map[top_m]
                        walk_wpd(node, f"{st_name}/{nm}", 1, allow_cache=True)
                for _, pkg_it, prel in messenger_pkgs:
                    if should_stop() or disconnected or rotate_requested:
                        break
                    walk_wpd(pkg_it, prel, 3, allow_cache=True)

            if zones.get("camera"):
                for top_c in CAMERA_TOP_DIRS:
                    if top_c in root_map and not should_stop() and not disconnected and not rotate_requested:
                        nm, node = root_map[top_c]
                        walk_wpd(node, f"{st_name}/{nm}", 1, allow_cache=True)

            if zones.get("media"):
                for top_med in MEDIA_TOP_DIRS:
                    if top_med in root_map and not should_stop() and not disconnected and not rotate_requested:
                        nm, node = root_map[top_med]
                        walk_wpd(node, f"{st_name}/{nm}", 1, allow_cache=True)

            if zones.get("other_android"):
                for nm, node in root_dirs:
                    if nm.lower() in HANDLED_ANDROID_ROOTS or nm.lower() in HARD_SKIP_DIRS:
                        continue
                    if should_stop() or disconnected or rotate_requested:
                        break
                    walk_wpd(node, f"{st_name}/{nm}", 1, allow_cache=False)
                for _, pkg_it, prel in other_android_pkgs:
                    if should_stop() or disconnected or rotate_requested:
                        break
                    walk_wpd(pkg_it, prel, 3, allow_cache=False)

        if not should_stop() and not disconnected and not rotate_requested:
            if root_dirs_total == 0:
                emit({"t": "WPD_EMPTY", "err": "storage root returned 0 folders (locked or MTP not ready)"})
            else:
                emit({
                    "t": "WPD_DONE",
                    "dirs": dirs_done,
                    "seen": items_seen,
                    "files": files_downloaded,
                    "skipped_dirs": skipped_done_dirs,
                    "root_dirs": root_dirs_total,
                })
        return 0
    except Exception as exc:
        emit({"t": "WPD_ERROR", "err": f"{type(exc).__name__}: {exc}"[:200]})
        return 1
    finally:
        if dev is not None:
            close_fn = safe_attr(dev, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass
        if ev_fh is not None:
            try:
                ev_fh.close()
            except OSError:
                pass
        gc.collect()
        wpd_com_uninit(co_init)


def run_cli_wpd_self_check(out_file: str = "") -> int:
    """Headless self-check used during Windows CI build to verify bundled WPD inside .exe."""
    mod = load_win_wpd_module()
    lines = []
    ok = False
    if mod is None:
        lines.append(f"WPD_FAIL: {_WPD_LOAD_ERROR or 'module is None'}")
    else:
        co = wpd_com_init()
        try:
            devs = mod.get_portable_devices()
            n_devs = len(devs) if devs is not None else 0
            for d in devs or []:
                if hasattr(d, "close"):
                    try:
                        d.close()
                    except Exception:
                        pass
            pd_cls = getattr(mod, "PortableDevice", None)
            pdc_cls = getattr(mod, "PortableDeviceContent", None)
            has_dl = bool(
                pdc_cls is not None
                and (hasattr(pdc_cls, "download_file") or hasattr(pdc_cls, "download"))
            )
            fast_cands = _get_wpd_resource_default_candidates(mod)
            has_fast_key = len(fast_cands) > 0
            has_fast_proto = _get_istream_read_proto() is not None
            lines.append(
                f"WPD_OK: devices={n_devs} has_PortableDevice={pd_cls is not None} "
                f"has_PortableDeviceContent={pdc_cls is not None} has_download={has_dl} "
                f"fast_key={has_fast_key}({len(fast_cands)}) fast_proto={has_fast_proto}"
            )
            ok = bool(has_fast_key and has_fast_proto)
        except Exception as exc:
            lines.append(f"WPD_FAIL: runtime {type(exc).__name__}: {exc}")
        finally:
            wpd_com_uninit(co)
    msg = "\n".join(lines) + "\n"
    if out_file:
        try:
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(msg)
        except OSError:
            pass
    try:
        sys.stdout.write(msg)
        sys.stdout.flush()
    except Exception:
        pass
    return 0 if ok else 1
