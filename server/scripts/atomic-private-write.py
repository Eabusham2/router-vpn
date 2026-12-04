#!/usr/bin/env python3
from __future__ import annotations

import os
import pathlib
import stat
import sys
import tempfile

MAX_BYTES = 32 << 20
PRIVATE_MODE = 0o600


def _validate_existing_ancestors(parent: pathlib.Path) -> None:
    for current in (parent, *parent.parents):
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RuntimeError(f"refusing non-directory/symlink private path component: {current}")


def ensure_private_parent(path: pathlib.Path) -> pathlib.Path:
    path = pathlib.Path(os.path.abspath(path))
    parent = path.parent
    # Validate lexical ancestors before creation so a symlink in an earlier path
    # component cannot redirect MkdirAll-equivalent work outside the intended
    # private state tree. Then re-check after creation before any file adoption.
    _validate_existing_ancestors(parent)
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _validate_existing_ancestors(parent)
    return path


def require_target_unchanged(path: pathlib.Path, before: os.stat_result | None, *, metadata: bool = False) -> None:
    try:
        current = path.lstat()
    except FileNotFoundError:
        current = None
    if before is None:
        if current is not None:
            raise RuntimeError(f"private target appeared before adoption: {path}")
        return
    if current is None:
        raise RuntimeError(f"private target disappeared before adoption: {path}")
    if (
        stat.S_ISLNK(current.st_mode)
        or not stat.S_ISREG(current.st_mode)
        or not os.path.samestat(before, current)
    ):
        raise RuntimeError(f"private target identity changed before adoption: {path}")
    if metadata and any(getattr(current, key) != getattr(before, key) for key in
                        ("st_mode", "st_uid", "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns")):
        raise RuntimeError(f"validated private target changed before adoption: {path}")


def atomic_private_write(path: pathlib.Path, body: bytes, *, expected: os.stat_result | None = None) -> None:
    if not body or len(body) > MAX_BYTES:
        raise RuntimeError(f"private output is empty or oversized: {path}")
    path = ensure_private_parent(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)):
        raise RuntimeError(f"refusing non-regular/symlink private target: {path}")
    if expected is not None:
        require_target_unchanged(path, expected, metadata=True)

    fd, name = tempfile.mkstemp(prefix=f".{path.name}.tmp-", dir=path.parent)
    tmp = pathlib.Path(name)
    adopted = False
    try:
        os.fchmod(fd, PRIVATE_MODE)
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        staged_stat = tmp.lstat()
        if (
            stat.S_ISLNK(staged_stat.st_mode)
            or not stat.S_ISREG(staged_stat.st_mode)
            or staged_stat.st_mode & 0o777 != PRIVATE_MODE
        ):
            raise RuntimeError(f"staged private target is unsafe: {tmp}")

        path = ensure_private_parent(path)
        require_target_unchanged(path, info)
        if expected is not None:
            require_target_unchanged(path, expected, metadata=True)
        os.replace(tmp, path)
        adopted = True

        # Success belongs only to the exact inode staged by this transaction.
        # A foreign process can replace the destination immediately after the
        # rename; without this check the caller would be told its private bytes
        # were durable even though a different file already owns the path.
        current = path.lstat()
        if (
            stat.S_ISLNK(current.st_mode)
            or not stat.S_ISREG(current.st_mode)
            or current.st_mode & 0o777 != PRIVATE_MODE
            or not os.path.samestat(staged_stat, current)
        ):
            raise RuntimeError(f"adopted private target identity changed before verification: {path}")
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            # The exact staged inode was verified at the target. Some filesystems
            # do not support directory fsync; returning an error now would be a
            # false post-rename transaction failure.
            pass
    finally:
        if not adopted:
            tmp.unlink(missing_ok=True)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        raise SystemExit("usage: atomic-private-write.py OUTPUT_PATH")
    body = sys.stdin.buffer.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise SystemExit("private output exceeds safety limit")
    try:
        atomic_private_write(pathlib.Path(argv[1]), body)
    except (OSError, RuntimeError) as exc:
        raise SystemExit(str(exc)) from exc
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
