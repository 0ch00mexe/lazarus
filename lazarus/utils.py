"""OS utilities, subprocess helpers, admin elevation, and path safety checks."""

import ctypes
import os
import subprocess
import sys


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
    try:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        env = dict(os.environ)
        env["LAZARUS_MTP_TARGET"] = target
        res = subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_cmd],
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
        if pid:
            try:
                run_hidden_subprocess(["taskkill", "/F", "/T", "/PID", str(pid)], timeout=4)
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


def pick_safe_default_output_dir(avoid_mount: str = "") -> str:
    """Pick a default recovery output folder on a DIFFERENT drive from avoid_mount."""
    home_default = os.path.join(os.path.expanduser("~"), "Lazarus_Recovered")

    if sys.platform.startswith("win"):
        avoid_letter = ""
        if avoid_mount and len(avoid_mount) >= 2 and avoid_mount[1] == ":":
            avoid_letter = avoid_mount[0].upper()
        try:
            kernel32 = ctypes.windll.kernel32
            bitmask = kernel32.GetLogicalDrives()
            best_letter = ""
            best_free = 0
            for i in range(26):
                if not (bitmask & (1 << i)):
                    continue
                letter = chr(ord("A") + i)
                if letter == avoid_letter:
                    continue
                root_path = f"{letter}:\\"
                if kernel32.GetDriveTypeW(root_path) not in (2, 3):
                    continue
                free_b = ctypes.c_ulonglong(0)
                if kernel32.GetDiskFreeSpaceExW(root_path, ctypes.byref(free_b), None, None):
                    if free_b.value > best_free:
                        best_free = free_b.value
                        best_letter = letter
            if avoid_letter:
                home_letter = os.path.splitdrive(os.path.abspath(home_default))[0][:1].upper()
                if home_letter != avoid_letter and home_letter:
                    return home_default
                if best_letter:
                    return f"{best_letter}:\\Lazarus_Recovered"
        except Exception:
            pass
        return home_default

    # Linux / macOS: if home_default is on a different filesystem from avoid_mount, use it.
    if not avoid_mount or not is_same_storage(home_default, avoid_mount):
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
                if is_same_storage(p, avoid_mount):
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
