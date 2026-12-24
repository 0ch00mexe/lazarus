"""Cross-platform device discovery (disks, USB, Linux GVFS/kio-fuse MTP, Windows WPD, backups)."""

import concurrent.futures
import ctypes
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import threading

from .utils import clean_linux_subproc_env, format_size, get_win_system_exe, run_hidden_subprocess

_LINUX_SKIP_BLOCK_PREFIXES = ("loop", "zram", "sr", "fd", "ram", "dm-")


def get_source_total_size(src: str) -> int:
    try:
        if os.path.isfile(src):
            return os.path.getsize(src)
    except OSError:
        pass
    # On POSIX block devices, SEEK_END works reliably; on Windows raw \\.\* it raises EINVAL
    if sys.platform.startswith("win") and src.startswith("\\\\.\\"):
        return 0
    try:
        with open(src, "rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            if pos > 0:
                return pos
    except OSError:
        pass
    return 0


def find_default_iphone_backup_dirs():
    candidates = []
    home = os.path.expanduser("~")
    if sys.platform.startswith("win"):
        appdata = os.environ.get("APPDATA", "")
        candidates.extend([
            os.path.join(appdata, "Apple Computer", "MobileSync", "Backup"),
            os.path.join(home, "Apple", "MobileSync", "Backup"),
        ])
    elif sys.platform == "darwin":
        candidates.append(os.path.join(home, "Library", "Application Support", "MobileSync", "Backup"))
    else:
        candidates.append(os.path.join(home, ".local", "share", "MobileSync", "Backup"))

    found = []
    seen = set()
    for base in candidates:
        if not base or not os.path.isdir(base):
            continue
        try:
            for entry in os.scandir(base):
                if entry.is_dir(follow_symlinks=False):
                    full = entry.path
                    key = os.path.normcase(os.path.abspath(full))
                    if key not in seen and os.path.isfile(os.path.join(full, "Manifest.db")):
                        seen.add(key)
                        found.append(full)
        except OSError:
            pass
    return found


def find_huawei_hisuite_backup_dirs():
    candidates = []
    home = os.path.expanduser("~")
    if sys.platform.startswith("win"):
        candidates.extend([
            os.path.join(home, "Documents", "Hisuite", "backup"),
            os.path.join(home, "Documents", "HiSuite", "backup"),
            os.path.join(home, "OneDrive", "Documents", "Hisuite", "backup"),
        ])
    elif sys.platform == "darwin":
        candidates.append(os.path.join(home, "Documents", "HiSuite", "backup"))

    found = []
    seen = set()
    for base in candidates:
        if not base or not os.path.isdir(base):
            continue
        try:
            for entry in os.scandir(base):
                if entry.is_dir(follow_symlinks=False):
                    full = entry.path
                    key = os.path.normcase(os.path.abspath(full))
                    if key not in seen:
                        seen.add(key)
                        found.append(full)
        except OSError:
            pass
    return found


def _parse_gio_mount_li_mtp(stdout: str) -> list:
    """Parse `gio mount -li` to discover both mounted and unmounted MTP/gphoto2 phones.

    Returns list of dicts: {name, uri, expected_gvfs_name}.
    """
    volumes = []
    seen_uris = set()
    cur_name = ""
    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        m_vol = re.match(r"^(?:Volume|Mount)\(\d+\):\s*(.+?)(?:\s*->\s*(.+))?$", line)
        if m_vol:
            cur_name = m_vol.group(1).strip()
            maybe_uri = (m_vol.group(2) or "").strip()
            if maybe_uri.startswith(("mtp://", "gphoto2://")):
                uri = maybe_uri.rstrip(",);")
                if uri not in seen_uris:
                    seen_uris.add(uri)
                    host = re.sub(r"^(mtp|gphoto2)://", "", uri).strip("/")
                    scheme = "gphoto2" if uri.startswith("gphoto2://") else "mtp"
                    volumes.append({
                        "name": cur_name if cur_name.lower() not in ("mtp", "gphoto2") else host,
                        "uri": uri,
                        "gvfs_name": f"{scheme}:host={host}",
                    })
            continue
        m_act = re.match(r"^(?:activation_root|default_location)\s*=\s*((?:mtp|gphoto2)://[^\s'\"]+)", line)
        if m_act:
            uri = m_act.group(1).rstrip(",);")
            if uri not in seen_uris:
                seen_uris.add(uri)
                host = re.sub(r"^(mtp|gphoto2)://", "", uri).strip("/")
                scheme = "gphoto2" if uri.startswith("gphoto2://") else "mtp"
                volumes.append({
                    "name": cur_name if cur_name and cur_name.lower() not in ("mtp", "gphoto2") else host,
                    "uri": uri,
                    "gvfs_name": f"{scheme}:host={host}",
                })
    return volumes


def _probe_linux_mtp_dirs_raw():
    """Probe GVFS & KDE kio-fuse MTP mounts + auto-mount unmounted `gio mount -li` MTP phones."""
    found = []
    seen_paths = set()
    if not sys.platform.startswith("linux"):
        return found

    uids = []
    for u in (os.environ.get("SUDO_UID"), str(os.getuid()) if hasattr(os, "getuid") else "1000"):
        if u and u.isdigit() and u not in uids:
            uids.append(u)
    try:
        if os.path.isdir("/run/user"):
            for entry in os.listdir("/run/user"):
                if entry.isdigit() and entry not in uids:
                    uids.append(entry)
    except OSError:
        pass

    def _add_path(path: str):
        norm = os.path.normpath(path)
        if norm not in seen_paths:
            seen_paths.add(norm)
            found.append(path)

    def _scan_gvfs_and_kio():
        for uid in uids:
            base = f"/run/user/{uid}"
            gvfs = os.path.join(base, "gvfs")
            try:
                for item in os.listdir(gvfs):
                    if item.startswith(("mtp:", "gphoto2:")):
                        _add_path(os.path.join(gvfs, item))
            except OSError:
                pass

            # KDE Plasma / CachyOS kio-fuse MTP mounts
            try:
                for entry in os.listdir(base):
                    if not entry.startswith("kio-fuse-"):
                        continue
                    mtp_root = os.path.join(base, entry, "mtp")
                    try:
                        for sub in os.listdir(mtp_root):
                            _add_path(os.path.join(mtp_root, sub))
                    except OSError:
                        pass
            except OSError:
                pass

    _scan_gvfs_and_kio()

    # On Hyprland / Sway / i3 / Arch without an open file manager, connected Android phones
    # appear in `gio mount -li` as unmounted MTP volumes until `gio mount <uri>` is invoked.
    gio_bin = shutil.which("gio")
    if gio_bin and (not hasattr(os, "geteuid") or os.geteuid() != 0):
        clean_env = clean_linux_subproc_env()
        try:
            res = subprocess.run(
                [gio_bin, "mount", "-li"],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=3, env=clean_env,
            )
            if res.returncode == 0 and res.stdout:
                vols = _parse_gio_mount_li_mtp(res.stdout)
                primary_uid = uids[0] if uids else "1000"
                primary_gvfs = f"/run/user/{primary_uid}/gvfs"
                mounted_any = False
                for v in vols:
                    expected = os.path.join(primary_gvfs, v["gvfs_name"])
                    if os.path.normpath(expected) in seen_paths:
                        continue
                    # Auto-mount the connected MTP volume so user never has to open a file manager!
                    try:
                        mres = subprocess.run(
                            [gio_bin, "mount", "--", v["uri"]],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            timeout=5, env=clean_env,
                        )
                        if mres.returncode == 0:
                            mounted_any = True
                    except Exception:
                        pass
                    _add_path(expected)
                if mounted_any:
                    _scan_gvfs_and_kio()
        except Exception:
            pass

    return found


def find_linux_mtp_phone_dirs(timeout: float = 6.0):
    """Hard-timeout wrapper so a wedged GVFS/kio-fuse mount can never freeze discovery."""
    if not sys.platform.startswith("linux"):
        return []
    result = []
    done = threading.Event()

    def _runner():
        try:
            result.extend(_probe_linux_mtp_dirs_raw())
        except Exception:
            pass
        finally:
            done.set()

    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    done.wait(timeout=timeout)
    return list(result)


def _list_win_logical_volumes():
    """Shared pure Win32 logical volume enumerator (no PowerShell, zero flicker)."""
    usb_items = []
    disk_items = []
    if not sys.platform.startswith("win"):
        return usb_items, disk_items
    try:
        kernel32 = ctypes.windll.kernel32
        bitmask = kernel32.GetLogicalDrives()
        for i in range(26):
            if not (bitmask & (1 << i)):
                continue
            letter = chr(ord("A") + i)
            root_path = f"{letter}:\\"
            dtype = kernel32.GetDriveTypeW(root_path)
            if dtype not in (2, 3):
                continue
            vol_buf = ctypes.create_unicode_buffer(256)
            fs_buf = ctypes.create_unicode_buffer(64)
            kernel32.GetVolumeInformationW(root_path, vol_buf, 256, None, None, None, fs_buf, 64)
            vol_name = vol_buf.value.strip() or "Локальный том"
            fs_name = fs_buf.value.strip()
            total_bytes = ctypes.c_ulonglong(0)
            kernel32.GetDiskFreeSpaceExW(root_path, None, ctypes.byref(total_bytes), None)
            size_val = total_bytes.value
            is_usb = dtype == 2
            tag = "[USB Флешка / SD]" if is_usb else "[Диск]"
            fs_part = f" · {fs_name}" if fs_name else ""
            item = {
                "kind": "disk",
                "label": f"{tag} {letter}: — {vol_name} ({format_size(size_val)}{fs_part})",
                "device": f"\\\\.\\{letter}:",
                "mount": root_path,
                "size": size_val,
                "fs": fs_name.upper(),
                "is_usb": is_usb,
                "is_ssd": False,
            }
            (usb_items if is_usb else disk_items).append(item)
    except Exception:
        pass
    return usb_items, disk_items


def _list_win_physical_drives():
    usb_items = []
    disk_items = []
    ps_exe = get_win_system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
    if not ps_exe:
        return usb_items, disk_items
    try:
        ps_cmd = (
            "Get-CimInstance Win32_DiskDrive | ForEach-Object { "
            "$idx=$_.Index; "
            "$mnts=@(Get-Partition -DiskNumber $idx -ErrorAction SilentlyContinue | "
            "Where-Object { $_.DriveLetter } | ForEach-Object { \"$($_.DriveLetter):\\\" }); "
            "[PSCustomObject]@{Index=$idx;Model=$_.Model;Size=$_.Size;InterfaceType=$_.InterfaceType;MediaType=$_.MediaType;Mounts=$mnts} "
            "} | ConvertTo-Json -Compress"
        )
        ps = run_hidden_subprocess(
            [ps_exe, "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_cmd],
            timeout=5,
        )
        if ps.returncode == 0 and ps.stdout.strip():
            data = json.loads(ps.stdout)
            if isinstance(data, dict):
                data = [data]
            for d in data:
                idx = d.get("Index")
                if idx is None:
                    continue
                size_val = int(d.get("Size") or 0)
                model = (d.get("Model") or "Накопитель").strip()
                iface = (d.get("InterfaceType") or "").upper()
                mtype = (d.get("MediaType") or "").lower()
                raw_mnts = d.get("Mounts") or []
                if isinstance(raw_mnts, str):
                    raw_mnts = [raw_mnts]
                mounts = [m for m in raw_mnts if isinstance(m, str) and m.strip()]
                is_usb = (iface == "USB") or ("removable" in mtype)
                is_ssd = ("ssd" in model.lower()) or ("nvme" in model.lower()) or ("solid" in mtype)
                tag = (
                    "[USB Флешка · Весь диск]"
                    if is_usb
                    else ("[SSD · Весь диск]" if is_ssd else "[HDD · Весь диск]")
                )
                item = {
                    "kind": "disk",
                    "label": f"{tag} #{idx}: {model} ({format_size(size_val)})",
                    "device": f"\\\\.\\PhysicalDrive{idx}",
                    "mount": "",
                    "mounts": mounts,
                    "size": size_val,
                    "fs": "",
                    "is_usb": is_usb,
                    "is_ssd": is_ssd,
                }
                (usb_items if is_usb else disk_items).append(item)
    except Exception:
        pass
    return usb_items, disk_items


def find_windows_mtp_devices(allow_ps_fallback: bool = True):
    """Detect connected Android / MTP phones on Windows.

    Fixes v8.0.7 bug where empty `[]` from WPD fell through to spawning a 5s PowerShell
    process on EVERY refresh when no phone was connected.
    """
    if not sys.platform.startswith("win"):
        return []

    from .wpd import find_wpd_devices_sync

    wpd_box = {"done": False, "devs": None}

    def _probe_wpd():
        try:
            wpd_box["devs"] = find_wpd_devices_sync()
        except Exception:
            wpd_box["devs"] = None
        finally:
            wpd_box["done"] = True

    t = threading.Thread(target=_probe_wpd, daemon=True)
    t.start()
    t.join(timeout=5.0)

    # IMPORTANT: `devs is not None` includes `[]` (WPD succeeded, 0 phones connected!)
    if wpd_box["done"] and wpd_box["devs"] is not None:
        return wpd_box["devs"]

    if not allow_ps_fallback:
        return []

    ps_script = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
        "$sh=New-Object -ComObject Shell.Application; "
        "$pc=$sh.Namespace(17); "
        "$out=@(); "
        "foreach($it in $pc.Items()){ "
        "  $p=[string]$it.Path; "
        "  $t=[string]$it.Type; "
        "  if($p -like '*{*}*' -or $p -like '*usb#*' -or $p -like '*wpdbusenum*' -or $t -match 'Portable|Mobile|Phone|Переносн|Мобильн|Телеф'){ "
        "    if($p -notmatch '^[A-Za-z]:\\\\'){ "
        "      $out += [PSCustomObject]@{Name=[string]$it.Name; Path=$p; Type=$t} "
        "    } "
        "  } "
        "}; "
        "if($out.Count -gt 0){ $out | ConvertTo-Json -Compress }"
    )
    ps_exe = get_win_system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
    if not ps_exe:
        return []
    try:
        res = run_hidden_subprocess(
            [ps_exe, "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            raw = json.loads(res.stdout)
            if isinstance(raw, dict):
                raw = [raw]
            devices = []
            seen = set()
            for d in raw:
                name = (d.get("Name") or "Android / MTP").strip()
                path = (d.get("Path") or "").strip()
                if not path or path in seen:
                    continue
                seen.add(path)
                devices.append({"name": name, "path": path, "type": (d.get("Type") or "").strip()})
            return devices
    except Exception:
        pass
    return []


def list_fast_local_sources():
    """Instant non-blocking initial device list (zero slow PowerShell/FUSE calls)."""
    if sys.platform.startswith("win"):
        usb_items, disk_items = _list_win_logical_volumes()
        return usb_items + disk_items
    return []


def _list_macos_sources():
    """Single-call macOS disk enumeration via `diskutil list -plist` including partitions/APFS."""
    usb_items = []
    disk_items = []
    try:
        res = run_hidden_subprocess(["diskutil", "list", "-plist"], timeout=6)
        if res.returncode != 0 or not res.stdout.strip():
            return usb_items, disk_items
        plist = plistlib.loads(res.stdout.encode("utf-8", errors="ignore"))
        for entry in plist.get("AllDisksAndPartitions", []):
            dev_id = entry.get("DeviceIdentifier")
            if not dev_id:
                continue
            children = list(entry.get("Partitions") or []) + list(entry.get("APFSVolumes") or [])
            child_mounts = []
            for ch in children:
                cm = ch.get("MountPoint") or ""
                if cm and cm not in child_mounts:
                    child_mounts.append(cm)
            dev_path = f"/dev/{dev_id}"
            rdev_path = f"/dev/r{dev_id}"
            size_bytes = int(entry.get("Size") or 0)
            mnt = entry.get("MountPoint") or ""
            all_mounts = ([mnt] if mnt else []) + [m for m in child_mounts if m != mnt]
            fs_name = (entry.get("Content") or "").upper()
            is_ext = bool(entry.get("OSInternal") is False)
            tag = "[USB Флешка / Внешний]" if is_ext else "[Диск]"
            desc = f"{dev_path} ({format_size(size_bytes)})" if size_bytes > 0 else dev_path
            item = {
                "kind": "disk",
                "label": f"{tag} {desc}",
                "device": rdev_path,
                "mount": mnt,
                "mounts": all_mounts,
                "size": size_bytes,
                "fs": fs_name,
                "is_usb": is_ext,
                "is_ssd": not is_ext,
            }
            (usb_items if is_ext else disk_items).append(item)
            for ch in children:
                ch_id = ch.get("DeviceIdentifier")
                ch_mnt = ch.get("MountPoint") or ""
                ch_sz = int(ch.get("Size") or 0)
                if not ch_id or not ch_mnt:
                    continue
                ch_name = ch.get("VolumeName") or os.path.basename(ch_mnt) or ch_id
                ch_fs = (ch.get("Content") or "").upper()
                ch_tag = "[USB Том]" if is_ext else "[Том]"
                ch_item = {
                    "kind": "disk",
                    "label": f"{ch_tag} {ch_name} (/dev/{ch_id}, {format_size(ch_sz)}) [{ch_mnt}]",
                    "device": f"/dev/r{ch_id}",
                    "mount": ch_mnt,
                    "mounts": [ch_mnt],
                    "size": ch_sz,
                    "fs": ch_fs,
                    "is_usb": is_ext,
                    "is_ssd": not is_ext,
                }
                (usb_items if is_ext else disk_items).append(ch_item)
    except Exception:
        pass
    return usb_items, disk_items


def _list_linux_sources():
    usb_items = []
    phone_items = []
    disk_items = []

    def _probe_lsblk():
        try:
            res = run_hidden_subprocess(
                ["lsblk", "-J", "-b", "-o", "NAME,SIZE,MODEL,TRAN,RM,ROTA,FSTYPE,MOUNTPOINT"],
                timeout=5,
            )
            if res.returncode == 0 and res.stdout.strip():
                return json.loads(res.stdout).get("blockdevices", [])
        except Exception:
            pass
        return []

    # Run lsblk and MTP mount discovery concurrently
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_blk = pool.submit(_probe_lsblk)
        f_mtp = pool.submit(find_linux_mtp_phone_dirs, 6.0)
        blockdevices = f_blk.result()
        mtp_dirs = f_mtp.result()

    def _collect_descendant_mounts(node) -> list:
        out = []
        m = node.get("MOUNTPOINT") or node.get("mountpoint") or ""
        if m and m not in out:
            out.append(m)
        for ch in node.get("children") or []:
            for cm in _collect_descendant_mounts(ch):
                if cm not in out:
                    out.append(cm)
        return out

    def walk(nodes, parent_usb=False, parent_ssd=False):
        for n in nodes:
            name = n.get("NAME") or n.get("name") or ""
            size_val = int(n.get("SIZE") or n.get("size") or 0)
            model = (n.get("MODEL") or n.get("model") or "").strip()
            tran = (n.get("TRAN") or n.get("tran") or "").lower()
            rm = n.get("RM") or n.get("rm")
            rota = n.get("ROTA") if "ROTA" in n else n.get("rota")
            fstype = (n.get("FSTYPE") or n.get("fstype") or "").upper()
            mnt = n.get("MOUNTPOINT") or n.get("mountpoint") or ""
            all_mounts = _collect_descendant_mounts(n)
            is_usb = parent_usb or (tran == "usb") or (rm in (True, 1, "1"))
            is_ssd = parent_ssd or (not is_usb and rota in (False, 0, "0"))
            skip_dev = any(name.startswith(pref) for pref in _LINUX_SKIP_BLOCK_PREFIXES)
            if name and not skip_dev and size_val > 0 and fstype != "SWAP":
                tag = "[USB Флешка / SD]" if is_usb else ("[SSD]" if is_ssd else "[HDD]")
                info = f"{tag} /dev/{name} ({format_size(size_val)})"
                if model:
                    info += f" — {model}"
                if fstype:
                    info += f" · {fstype}"
                if mnt:
                    info += f" [{mnt}]"
                item = {
                    "kind": "disk",
                    "label": info,
                    "device": f"/dev/{name}",
                    "mount": mnt,
                    "mounts": all_mounts,
                    "size": size_val,
                    "fs": fstype,
                    "is_usb": is_usb,
                    "is_ssd": is_ssd,
                }
                (usb_items if is_usb else disk_items).append(item)
            walk(n.get("children") or [], is_usb, is_ssd)

    walk(blockdevices)

    for mtp_dir in mtp_dirs:
        base_nm = os.path.basename(mtp_dir)
        # Clean ugly gvfs mount names like "mtp:host=HUAWEI_ELS-NX9_..."
        clean_nm = re.sub(r"^(mtp|gphoto2):host=", "", base_nm).replace("_", " ").strip() or base_nm
        phone_items.append({
            "kind": "phone",
            "label": f"[Телефон Android MTP] {clean_nm}",
            "device": mtp_dir,
            "mount": mtp_dir,
            "size": 0,
            "fs": "MTP",
            "is_usb": True,
            "is_ssd": False,
        })

    return usb_items, phone_items, disk_items


def list_all_sources():
    """Unified fast device discovery across Windows, macOS, and Linux."""
    usb_items = []
    phone_items = []
    disk_items = []

    if sys.platform.startswith("win"):
        u1, d1 = _list_win_logical_volumes()
        usb_items.extend(u1)
        disk_items.extend(d1)
        # Run WMI physical drives + WPD MTP discovery in parallel!
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_phys = pool.submit(_list_win_physical_drives)
            f_mtp = pool.submit(find_windows_mtp_devices, True)
            u2, d2 = f_phys.result()
            mtps = f_mtp.result()
        usb_items.extend(u2)
        disk_items.extend(d2)
        for mtp in mtps:
            phone_items.append({
                "kind": "win_mtp",
                "label": f"[Телефон Android / MTP] {mtp['name']}",
                "device": f"win_mtp::{mtp['path']}",
                "mtp_name": mtp["name"],
                "mtp_path": mtp["path"],
                "mount": "",
                "size": 0,
                "fs": "MTP",
                "is_usb": True,
                "is_ssd": False,
            })
    elif sys.platform == "darwin":
        usb_items, disk_items = _list_macos_sources()
    else:
        usb_items, phone_items, disk_items = _list_linux_sources()

    for bdir in find_default_iphone_backup_dirs():
        phone_items.append({
            "kind": "phone",
            "label": f"[iPhone · Локальная копия] {os.path.basename(bdir)[:16]}",
            "device": bdir,
            "mount": bdir,
            "size": 0,
            "fs": "IOS_BACKUP",
            "is_usb": False,
            "is_ssd": False,
        })

    for hdir in find_huawei_hisuite_backup_dirs():
        phone_items.append({
            "kind": "phone",
            "label": f"[Huawei HiSuite · Копия] {os.path.basename(hdir)[:24]}",
            "device": hdir,
            "mount": hdir,
            "size": 0,
            "fs": "HISUITE_BACKUP",
            "is_usb": False,
            "is_ssd": False,
        })

    return usb_items + phone_items + disk_items
