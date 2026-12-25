"""Bounded local reads and durable, same-filesystem publication."""

import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path


def read_input(path: Path) -> str:
    """Read the actual opened file, preserving line endings and bounding growth."""
    limit = 2_000_000
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Input must be a regular file, not a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Input must be a regular file, not a symlink")
        if info.st_size > limit:
            raise ValueError("Input exceeds the 2 MB file limit")
        content = handle.read(limit + 1)
    if len(content) > limit:
        raise ValueError("Input exceeds the 2 MB file limit")
    return content.decode("utf-8")


def sync_directory(path: Path) -> None:
    if os.name == "posix":
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def publish_directory(stage: Path, destination: Path) -> None:
    """Atomically publish a sibling without replacing even a racing empty directory."""
    if stage.parent != destination.parent:
        raise ValueError("Maintenance staging must be beside the destination")
    if destination.exists() or destination.is_symlink():
        raise ValueError("Destination appeared during maintenance")
    if sys.platform not in ("darwin", "linux"):
        os.rename(stage, destination)
        return

    # Python's os.rename on POSIX silently replaces empty directories. Use
    # renameat2(RENAME_NOREPLACE) or Darwin renameatx_np(RENAME_EXCL).
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    name, flags = ("renameatx_np", 0x4) if sys.platform == "darwin" else ("renameat2", 0x1)
    rename = getattr(libc, name, None)
    if rename is None:
        raise RuntimeError("System does not support exclusive directory rename")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    parent = os.open(stage.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if rename(parent, os.fsencode(stage.name), parent, os.fsencode(destination.name), flags):
            code = ctypes.get_errno()
            error = OSError(code, os.strerror(code))
            if isinstance(error, FileExistsError):
                raise ValueError("Destination appeared during maintenance") from error
            raise error
    finally:
        os.close(parent)


def atomic_write(path: Path, data: bytes, *, mode: int | None = None) -> None:
    """Replace operator-owned vault internals only. Never use for user file conversion."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        inherited = 0o600
    else:
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Refusing to replace a symlink or non-regular file")
        inherited = info.st_mode & 0o777
    fd, temporary = tempfile.mkstemp(prefix=".relayvault-write-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), inherited if mode is None else mode)
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def publish_output(path: Path, data: bytes) -> None:
    """Link a complete private file under a fresh name, never replacing an editor's work."""
    if sys.platform not in ("darwin", "linux"):
        raise RuntimeError("Private --output requires Linux or macOS")
    if not path.name or ".." in path.parts:
        raise ValueError("Choose a new file in a private directory without parent traversal")
    # Pin the operator-controlled directory before creating even a temporary plaintext file.
    # Earlier ancestors, ACLs and other processes under this UID remain a trust boundary.
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("Output directory must be owned by you and private (0700)")
        temporary = ".relayvault-write-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fchmod(handle.fileno(), 0o600)
                os.fsync(handle.fileno())
            try:
                os.link(
                    temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False
                )
            except FileExistsError:
                raise ValueError("Output already exists. Review it and choose a new --output path") from None
        finally:
            os.unlink(temporary, dir_fd=directory)
        os.fsync(directory)
    finally:
        os.close(directory)
