"""OS utilities, subprocess helpers, admin elevation, and path safety checks."""

import ctypes
import os
import subprocess
import sys
import tempfile


def get_win_system_exe(rel_path: str) -> str:
    """Resolve an immutable executable path inside Windows System32 via GetSystemDirectoryW.

    Avoids user-mutable %SystemRoot% and prevents CWD/PATH binary planting under Admin.
    """
    if not sys.platform.startswith("win"):
        return ""
    try:
        buf = ctypes.create_unicode_buffer(512)
        n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
        if n and n < len(buf):
            sys32 = buf.value
            cand = os.path.normpath(os.path.join(sys32, rel_path))
            if os.path.isfile(cand):
                return cand
    except Exception:
        pass
    return ""


def get_effective_user_home() -> str:
    """Return the real desktop user's home directory even when launched via sudo on Linux/macOS."""
    if not sys.platform.startswith("win"):
        sudo_user = os.environ.get("SUDO_USER", "").strip()
        if sudo_user and sudo_user != "root":
            try:
                import pwd
                pw_dir = pwd.getpwnam(sudo_user).pw_dir
                if pw_dir and os.path.isdir(pw_dir):
                    return pw_dir
            except Exception:
                pass
    return os.path.expanduser("~")


def atomic_write_text(path: str, content: str, encoding: str = "utf-8"):
    """Atomically write a text file in the same directory without following symlinks."""
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding=encoding,
            dir=parent,
            prefix=".lazarus_tmp_",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = tf.name
            tf.write(content)
        try:
            os.chmod(tmp_path, 0o644)
        except OSError:
            pass
        os.replace(tmp_path, path)
        tmp_path = ""
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def open_new_binary_nofollow(path: str):
    """Create and open a brand-new binary file without following symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(path, flags, 0o644)
    return os.fdopen(fd, "wb")


def clean_linux_subproc_env():
    """Strip PyInstaller's LD_LIBRARY_PATH so system binaries load host libs cleanly.

    Returns None when not frozen on Linux (avoids copying os.environ unnecessarily).
    """
    if not sys.platform.startswith("linux") or not getattr(sys, "frozen", False):
        return None
    env = dict(os.environ)
    orig_ld = env.get("LD_LIBRARY_PATH_ORIG")
    if orig_ld is not None:
        env["LD_LIBRARY_PATH"] = orig_ld
    else:
        env.pop("LD_LIBRARY_PATH", None)
    return env


def run_hidden_subprocess(cmd, timeout=6):
    """Run an OS utility silently with zero console flicker on Windows.

    Fixes v8.0.7 bug where every non-zero exit code / OSError on Linux triggered
    a blind synchronous second execution of the same command.
    """
    kwargs = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
    }
    clean_env = None
    if sys.platform.startswith("win"):
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        kwargs["startupinfo"] = si
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    elif sys.platform.startswith("linux"):
        clean_env = clean_linux_subproc_env()
        if clean_env is not None:
            kwargs["env"] = clean_env

    res = subprocess.run(cmd, **kwargs)
    # Only retry once without custom env if frozen Linux binary hit a dynamic loader error (126/127)
    if clean_env is not None and res.returncode in (126, 127):
        kwargs.pop("env", None)
        return subprocess.run(cmd, **kwargs)
    return res


def win_keep_awake(enable: bool):
    """Prevent Windows sleep / idle USB power-down during long recoveries."""
    if not sys.platform.startswith("win"):
        return
    try:
        # ES_CONTINUOUS (0x80000000) | ES_SYSTEM_REQUIRED (0x00000001)
        flags = 0x80000001 if enable else 0x80000000
        ctypes.windll.kernel32.SetThreadExecutionState(flags)
    except Exception:
        pass


def is_admin() -> bool:
    if sys.platform.startswith("win"):
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def relaunch_as_admin() -> bool:
    if not sys.platform.startswith("win"):
        return False
    try:
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        if getattr(sys, "frozen", False):
            exe = sys.executable
            params = subprocess.list2cmdline(sys.argv[1:])
        elif sys.argv and sys.argv[0].endswith("__main__.py"):
            exe = sys.executable
            params = subprocess.list2cmdline(["-m", "lazarus", *sys.argv[1:]])
        else:
            exe = sys.executable
            params = subprocess.list2cmdline([os.path.abspath(sys.argv[0]), *sys.argv[1:]])
        res = shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        return bool(res and int(res) > 32)
    except Exception:
        return False


def win_soft_reset_wpd_device(mtp_name: str) -> bool:
    """Programmatically bounce ONLY the matching Windows WPD device (requires Admin).

    Passes device name strictly via environment variable (LAZARUS_MTP_TARGET)
    to completely eliminate any possibility of PowerShell command injection.
    """
    if not sys.platform.startswith("win") or not is_admin():
        return False
    target = (mtp_name or "").strip()
    if not target:
        return False
    ps_cmd = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "$t=$env:LAZARUS_MTP_TARGET.ToLower(); "
        "if (-not $t) { exit 2 }; "
        "$devs = @(Get-PnpDevice -Class WPD | Where-Object { $_.Status -in @('OK','Error','Unknown','Degraded') }); "
        "$m = @($devs | Where-Object { $_.FriendlyName -and $_.FriendlyName.ToLower().Contains($t) }); "
        "if ($m.Count -eq 0 -and $devs.Count -eq 1) { $m = $devs }; "
        "if ($m.Count -eq 0) { exit 2 }; "
        "foreach ($d in $m) { "
        "  Disable-PnpDevice -InstanceId $d.InstanceId -Confirm:$false | Out-Null; "
        "  Start-Sleep -Milliseconds 900; "
        "  Enable-PnpDevice -InstanceId $d.InstanceId -Confirm:$false | Out-Null; "
        "}; "
        "exit 0"
    )
    ps_exe = get_win_system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
    if not ps_exe:
        return False
    try:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        env = dict(os.environ)
        env["LAZARUS_MTP_TARGET"] = target
        res = subprocess.run(
            [ps_exe, "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            startupinfo=si,
            creationflags=0x08000000,
            env=env,
        )
        return res.returncode == 0
    except Exception:
        return False


def force_kill_process(proc):
    """Terminate a child subprocess reliably (handles both Popen and _WinHandleProc)."""
    if proc is None:
        return
    try:
        if proc.poll() is not None:
            return
    except Exception:
        pass
    try:
        proc.terminate()
    except Exception:
        pass
    try:
        wait_fn = getattr(proc, "wait", None)
        if callable(wait_fn):
            wait_fn(timeout=1.2)
            if proc.poll() is not None:
                return
    except Exception:
        pass
    try:
        kill_fn = getattr(proc, "kill", None)
        if callable(kill_fn):
            kill_fn()
    except Exception:
        pass
    if sys.platform.startswith("win"):
        pid = getattr(proc, "pid", None)
        taskkill_exe = get_win_system_exe("taskkill.exe")
        if pid and taskkill_exe:
            try:
                run_hidden_subprocess([taskkill_exe, "/F", "/T", "/PID", str(pid)], timeout=4)
            except Exception:
                pass
    try:
        close_fn = getattr(proc, "close", None)
        if callable(close_fn):
            close_fn()
    except Exception:
        pass


def format_size(num_bytes: int) -> str:
    if not num_bytes or num_bytes <= 0:
        return "0 Б"
    units = ["Б", "КБ", "МБ", "ГБ", "ТБ"]
    val = float(num_bytes)
    for unit in units:
        if val < 1024 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "Б" else f"{int(val)} Б"
        val /= 1024.0
    return f"{num_bytes} Б"


def format_eta(seconds: float) -> str:
    if seconds <= 0 or seconds > 86400 * 14:
        return "—"
    s = int(seconds)
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    if h > 0:
        return f"~{h} ч {m} мин"
    if m > 0:
        return f"~{m} мин {sec} с"
    return f"~{sec} с"


def get_windows_logical_bitmask() -> int:
    if not sys.platform.startswith("win"):
        return 0
    try:
        return int(ctypes.windll.kernel32.GetLogicalDrives())
    except Exception:
        return 0


def _existing_ancestor(path: str) -> str:
    cur = os.path.abspath(path)
    while cur and not os.path.exists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return cur


def is_same_storage(out_dir: str, src_mount: str) -> bool:
    """Safely check whether out_dir resides on the same filesystem/volume as src_mount.

    Fixes v8.0.7 bugs:
    - On Linux, startswith("/") was always True even for separate mounted drives.
    - On Windows, startswith("C:\\mnt\\disk1") falsely matched "C:\\mnt\\disk10".
    """
    if not out_dir or not src_mount:
        return False
    out_abs = os.path.abspath(out_dir)
    src_abs = os.path.abspath(src_mount)

    if sys.platform.startswith("win"):
        out_drv = os.path.splitdrive(out_abs)[0].lower()
        src_drv = os.path.splitdrive(src_abs)[0].lower()
        if out_drv and src_drv:
            return out_drv == src_drv
        return False

    try:
        out_anc = _existing_ancestor(out_abs)
        if os.path.exists(src_abs) and os.path.exists(out_anc):
            return os.stat(out_anc).st_dev == os.stat(src_abs).st_dev
    except OSError:
        pass

    try:
        return os.path.commonpath([out_abs, src_abs]) == src_abs
    except ValueError:
        return False


def _collect_source_mounts(src: dict) -> list:
    mounts = []
    if not isinstance(src, dict):
        return mounts
    m = src.get("mount")
    if m:
        mounts.append(m)
    for item in src.get("mounts") or ():
        if item and item not in mounts:
            mounts.append(item)
    return mounts


def is_same_or_nested_storage(out_dir: str, src: dict) -> bool:
    """Return True if writing recovered files to out_dir would overwrite or nest inside src."""
    if not out_dir or not isinstance(src, dict):
        return False
    kind = src.get("kind", "")
    mounts = _collect_source_mounts(src)
    if kind == "disk":
        return any(is_same_storage(out_dir, m) for m in mounts)
    if kind == "phone":
        # Prevent writing recovered files inside a local source folder / backup directory
        out_real = os.path.realpath(os.path.abspath(out_dir))
        for m in mounts:
            if not m or "/gvfs/" in m.lower():
                continue
            src_real = os.path.realpath(os.path.abspath(m))
            try:
                if os.path.commonpath([src_real, out_real]) == src_real:
                    return True
            except ValueError:
                pass
    return False


def pick_safe_default_output_dir(avoid_mount="") -> str:
    """Pick a default recovery output folder on a DIFFERENT drive from avoid_mount(s)."""
    avoid_list = (
        [m for m in avoid_mount if m]
        if isinstance(avoid_mount, (list, tuple, set))
        else ([avoid_mount] if avoid_mount else [])
    )
    home_default = os.path.join(get_effective_user_home(), "Lazarus_Recovered")

    if sys.platform.startswith("win"):
        avoid_letters = set()
        for am in avoid_list:
            if am and len(am) >= 2 and am[1] == ":":
                avoid_letters.add(am[0].upper())
        try:
            kernel32 = ctypes.windll.kernel32
            bitmask = kernel32.GetLogicalDrives()
            best_letter = ""
            best_free = 0
            for i in range(26):
                if not (bitmask & (1 << i)):
                    continue
                letter = chr(ord("A") + i)
                if letter in avoid_letters:
                    continue
                root_path = f"{letter}:\\"
                if kernel32.GetDriveTypeW(root_path) not in (2, 3):
                    continue
                free_b = ctypes.c_ulonglong(0)
                if kernel32.GetDiskFreeSpaceExW(root_path, ctypes.byref(free_b), None, None):
                    if free_b.value > best_free:
                        best_free = free_b.value
                        best_letter = letter
            if avoid_letters:
                home_letter = os.path.splitdrive(os.path.abspath(home_default))[0][:1].upper()
                if home_letter and home_letter not in avoid_letters:
                    return home_default
                if best_letter:
                    return f"{best_letter}:\\Lazarus_Recovered"
        except Exception:
            pass
        return home_default

    # Linux / macOS: if home_default is on a different filesystem from all avoid_mounts, use it.
    if not avoid_list or not any(is_same_storage(home_default, am) for am in avoid_list):
        return home_default

    # Otherwise search mounted external/secondary volumes with maximum free space.
    candidates = []
    user = os.environ.get("SUDO_USER") or os.environ.get("USER") or ""
    roots = ["/mnt", "/media", "/Volumes"]
    if user:
        roots.extend([f"/run/media/{user}", f"/media/{user}"])
    for root in roots:
        if not os.path.isdir(root):
            continue
        try:
            for entry in os.scandir(root):
                if not entry.is_dir(follow_symlinks=False):
                    continue
                p = entry.path
                if any(is_same_storage(p, am) for am in avoid_list):
                    continue
                if os.access(p, os.W_OK):
                    try:
                        st = os.statvfs(p)
                        free_b = st.f_bavail * st.f_frsize
                        candidates.append((free_b, os.path.join(p, "Lazarus_Recovered")))
                    except OSError:
                        pass
        except OSError:
            pass

    if candidates:
        candidates.sort(key=lambda item: item[0], reverse=True)
        return candidates[0][1]
    return home_default


def enable_hidpi():
    if sys.platform.startswith("win"):
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass


def apply_win_dark_titlebar(root, dark: bool = True):
    """Apply native Windows 10/11 immersive dark/light titlebar."""
    if not sys.platform.startswith("win"):
        return
    try:
        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        if not hwnd:
            hwnd = root.winfo_id()
        val = ctypes.c_int(1 if dark else 0)
        dwmapi = ctypes.windll.dwmapi
        for attr in (20, 19):
            try:
                dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(val), ctypes.sizeof(val))
            except Exception:
                pass
    except Exception:
        pass
