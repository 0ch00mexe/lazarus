"""Main CLI & GUI entrypoint for Lazarus (100% offline recovery)."""

import os
import sys


def _ensure_std_streams():
    if sys.stdout is None:
        try:
            sys.stdout = open(os.devnull, "w", encoding="utf-8")
        except Exception:
            pass
    if sys.stderr is None:
        try:
            sys.stderr = open(os.devnull, "w", encoding="utf-8")
        except Exception:
            pass


def main(argv=None) -> int:
    _ensure_std_streams()
    args = list(sys.argv[1:] if argv is None else argv)

    if "--check-wpd" in args:
        idx = args.index("--check-wpd")
        out_f = args[idx + 1] if (idx + 1) < len(args) else ""
        from .wpd import run_cli_wpd_self_check
        return run_cli_wpd_self_check(out_f)

    if "--wpd-worker" in args:
        idx = args.index("--wpd-worker")
        cfg_f = args[idx + 1] if (idx + 1) < len(args) else ""
        from .wpd import run_cli_wpd_worker
        return run_cli_wpd_worker(cfg_f)

    from .utils import enable_hidpi
    enable_hidpi()

    import tkinter as tk
    from .ui.app import LazarusApp

    root = tk.Tk()
    LazarusApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
