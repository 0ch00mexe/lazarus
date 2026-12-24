"""Sector-aligned buffered reader for raw Windows disks and POSIX block devices."""

import os
import sys


class SectorAlignedReader:
    """
    Raw Windows disk handles (\\\\.\\C:, \\\\.\\PhysicalDriveN) require sector-aligned
    offsets & sizes when opened with buffering=0. This wrapper provides a standard
    file-like API (seek/tell/read) while fixing:
      - Redundant seek() syscalls on sequential non-raw reads
      - Tail truncation from rounding total_size down to 4096 instead of 512
      - False EOF on partial unbuffered kernel reads
      - read(-1) support on raw Windows devices
    """

    ALIGN = 4096
    MIN_SECTOR = 512
    CACHE_WINDOW = 262144  # 256 KB aligned cache window

    def __init__(self, path: str, total_size: int = 0):
        self.path = path
        self.total_size = int(total_size or 0)
        self.is_raw_win = sys.platform.startswith("win") and path.startswith("\\\\.\\")
        self._raw = open(path, "rb", buffering=0 if self.is_raw_win else 1024 * 1024)
        self._pos = 0
        self._raw_pos = 0
        self._cache_start = -1
        self._cache_buf = b""

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def close(self):
        try:
            self._raw.close()
        except Exception:
            pass

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._pos + offset
        elif whence == os.SEEK_END:
            if self.total_size > 0:
                target = self.total_size + offset
            elif not self.is_raw_win:
                target = self._raw.seek(offset, os.SEEK_END)
                self._raw_pos = target
            else:
                target = self._pos
        else:
            target = offset
        self._pos = max(0, int(target))
        return self._pos

    def _read_exact_raw(self, size: int) -> bytes:
        """Read up to `size` bytes from an unbuffered handle without spurious short-read EOF."""
        buf = self._raw.read(size)
        if not buf or len(buf) >= size:
            return buf or b""
        parts = [buf]
        rem = size - len(buf)
        while rem > 0:
            chunk = self._raw.read(rem)
            if not chunk:
                break
            parts.append(chunk)
            rem -= len(chunk)
        return b"".join(parts)

    def read(self, n: int = -1) -> bytes:
        if not self.is_raw_win:
            if self._raw_pos != self._pos:
                self._raw.seek(self._pos)
                self._raw_pos = self._pos
            try:
                data = self._raw.read(n)
            except OSError:
                self._raw_pos = -1
                raise
            self._pos += len(data)
            self._raw_pos = self._pos
            return data

        if n == 0:
            return b""
        if n < 0:
            if self.total_size > 0:
                n = max(0, self.total_size - self._pos)
            else:
                n = self.CACHE_WINDOW
            if n == 0:
                return b""

        if self.total_size > 0:
            if self._pos >= self.total_size:
                return b""
            n = min(n, self.total_size - self._pos)

        # Serve from 256 KB aligned RAM cache when hit
        if (
            self._cache_start >= 0
            and self._pos >= self._cache_start
            and (self._pos + n) <= (self._cache_start + len(self._cache_buf))
        ):
            rel = self._pos - self._cache_start
            self._pos += n
            return self._cache_buf[rel : rel + n]

        # Align down to 4096 when not near EOF, else 512-byte sector so tail bytes are never lost
        align = self.ALIGN
        aligned_start = (self._pos // align) * align
        lead = self._pos - aligned_start
        need = lead + n

        # For small reads (<= 128 KB), prefetch a 256 KB aligned window into cache
        if need <= 131072:
            aligned_len = self.CACHE_WINDOW
        else:
            aligned_len = ((need + align - 1) // align) * align

        if self.total_size > 0 and aligned_start + aligned_len > self.total_size:
            avail = self.total_size - aligned_start
            aligned_len = (avail // self.MIN_SECTOR) * self.MIN_SECTOR
            if aligned_len < need:
                # Try 512-byte alignment if 4096-byte alignment overshot near EOF
                aligned_start = (self._pos // self.MIN_SECTOR) * self.MIN_SECTOR
                lead = self._pos - aligned_start
                avail = self.total_size - aligned_start
                aligned_len = (avail // self.MIN_SECTOR) * self.MIN_SECTOR
            if aligned_len <= 0:
                return b""

        if self._raw_pos != aligned_start:
            self._raw.seek(aligned_start)
            self._raw_pos = aligned_start
        try:
            raw_buf = self._read_exact_raw(aligned_len)
        except OSError:
            self._raw_pos = -1
            raise
        self._raw_pos = aligned_start + len(raw_buf)
        if not raw_buf or len(raw_buf) <= lead:
            return b""

        if len(raw_buf) <= self.CACHE_WINDOW:
            self._cache_start = aligned_start
            self._cache_buf = raw_buf

        out = raw_buf[lead : lead + n]
        self._pos += len(out)
        return out
