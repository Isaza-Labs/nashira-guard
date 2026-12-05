"""Owner-only files: atomic JSON writes and append-only JSON lines, both created 0600 in 0700 directories."""
from __future__ import annotations

import json
import os
import stat
import tempfile


class UnsafePath(Exception):
    """A directory or file that someone other than its owner could write, or a symlink where a file belongs."""


def ensure_private_dir(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.stat(path, follow_symlinks=False)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise UnsafePath(f"{path} is not a directory")
    if st.st_uid != os.geteuid():
        if st.st_mode & 0o022:
            raise UnsafePath(f"{path} is writable by others and not ours")
        return
    if st.st_mode & 0o077:
        os.chmod(path, 0o700)


def check_private_file(path: str) -> None:
    """Owner-only file in an owner-only directory, owned by this user or root."""
    me = os.geteuid()
    for target in (os.path.dirname(os.path.abspath(path)), path):
        st = os.stat(target, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode):
            raise UnsafePath(f"{target} is a symlink")
        if st.st_mode & 0o077:
            raise UnsafePath(f"{target} is accessible to group or others ({oct(st.st_mode & 0o777)})")
        if st.st_uid not in (me, 0):
            raise UnsafePath(f"{target} is owned by uid {st.st_uid}")


def write_json_atomic(path: str, obj) -> None:
    """Temp file, fsync, rename, fsync the directory. Raises OSError on any failure; the old file is then intact."""
    d = os.path.dirname(os.path.abspath(path))
    ensure_private_dir(d)
    data = json.dumps(obj, sort_keys=True, indent=1).encode()
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write made no progress")
            view = view[n:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
        dfd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def append_jsonl(path: str, obj) -> None:
    """One JSON object per line, file created 0600. O_NOFOLLOW so a planted symlink is refused."""
    ensure_private_dir(os.path.dirname(os.path.abspath(path)))
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        if os.fstat(fd).st_mode & 0o077:
            os.fchmod(fd, 0o600)
        os.write(fd, (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode())
    finally:
        os.close(fd)
