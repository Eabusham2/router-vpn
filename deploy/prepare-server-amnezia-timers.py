#!/usr/bin/env python3
"""Apply verified timer, UDP control and padding fixes to the pinned AWG server."""
from pathlib import Path
import argparse
import importlib.util
import os
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REVISION = '08fe3d33bbb116be09a6183d02609311b8b0c9e8'
# This server release already includes the timer lock correction upstream.
# Keep its exact fixed source and still run the same real callback regression.
TIMER_BLOB = 'bebe4ea48b9d9bcd93b585227c4ffd8f564490f0'
SEND = 'device/send.go'
SEND_BLOB = '938d8c258da722abdfd9f72a72f05168d72db68f'
SEND_SETUP_OLD = b'func (device *Device) RoutineEncryption(id int) {\n\tvar nonce [chacha20poly1305.NonceSize]byte\n'
SEND_SETUP_NEW = SEND_SETUP_OLD + b'''
\t// Each worker consumes independent bytes from the OS CSPRNG in batches.
\t// S4 remains unchanged on the wire, including when updated at runtime.
\tvar paddingRandom [4096]byte
\tpaddingRandomOffset := len(paddingRandom)
'''
SEND_FILL_OLD = b'\t\t\t// fill crypto padding\n\t\t\tcrypt := elem.buffer[:elem.padding]\n\t\t\trand.Read(crypt)\n'
SEND_FILL_NEW = b'''\t\t\t// fill crypto padding
\t\t\tcrypt := elem.buffer[:elem.padding]
\t\t\tif len(crypt) > len(paddingRandom) {
\t\t\t\trand.Read(crypt)
\t\t\t} else {
\t\t\t\tif paddingRandomOffset+len(crypt) > len(paddingRandom) {
\t\t\t\t\trand.Read(paddingRandom[:])
\t\t\t\t\tpaddingRandomOffset = 0
\t\t\t\t}
\t\t\t\tpaddingRandomOffset += copy(crypt, paddingRandom[paddingRandomOffset:])
\t\t\t}
'''
_spec = importlib.util.spec_from_file_location('server_awg_timer_patch', ROOT / 'deploy/prepare-amnezia-timers.py')
TIMERS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(TIMERS)


def regular(path, maximum):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Server timer input must be a regular owned file')
    info = path.stat()
    if info.st_nlink != 1 or not 0 < info.st_size <= maximum:
        raise ValueError('Server timer input has another owner or invalid bounds')
    return path.read_bytes(), stat.S_IMODE(info.st_mode)


def paths(source, revision):
    if revision != REVISION:
        raise ValueError('Server timer repair requires the unchanged pinned AWG revision')
    source = Path(source).absolute()
    if source.is_symlink() or not source.is_dir() or source.resolve() != source:
        raise ValueError('Server timer repair requires its canonical owned checkout')
    for name in ('device', 'conn'):
        directory = source / name
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError('Server AWG repair lost its original source directory')
    # Docker consumes the tar archive of this exact revision. A local checkout
    # supplies independent Git identity as well; never reset or rewrite it.
    if (source / '.git').exists():
        actual = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
        if actual != revision:
            raise ValueError('Server timer checkout differs from its declared pinned revision')
    return source / TIMERS.TIMER, source / TIMERS.BIND, source / TIMERS.TEST, source / SEND


def replace_owned(path, data, mode):
    fd, name = tempfile.mkstemp(prefix='.routervpn-timer-', dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
        temporary.chmod(mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def verify_timer(data):
    if TIMERS.git_blob(data) != TIMER_BLOB or data.count(TIMERS.NEW) != 1 or TIMERS.OLD in data:
        raise ValueError('Pinned AWG server lost its upstream timer lock correction')


def original_send(data):
    if data.count(SEND_SETUP_NEW) != 1 or data.count(SEND_FILL_NEW) != 1:
        raise ValueError('Prepared AWG padding differs from the verified worker-local batch')
    restored = data.replace(SEND_SETUP_NEW, SEND_SETUP_OLD, 1).replace(SEND_FILL_NEW, SEND_FILL_OLD, 1)
    if TIMERS.git_blob(restored) != SEND_BLOB:
        raise ValueError('Prepared AWG padding contains unrelated source changes')
    return restored


def verify(source, revision):
    timer, bind, test, send = paths(source, revision)
    data, _ = regular(timer, 64 * 1024)
    verify_timer(data)
    data, _ = regular(bind, 64 * 1024)
    TIMERS.original_bind(data)
    actual_test, _ = regular(test, 256 * 1024)
    if actual_test != TIMERS.test_source():
        raise ValueError('Server timer regression differs from the exact native control')
    send_data, _ = regular(send, 64 * 1024)
    original_send(send_data)


def prepare(source, revision):
    timer, bind, test, send = paths(source, revision)
    data, _ = regular(timer, 64 * 1024)
    verify_timer(data)
    bind_data, bind_mode = regular(bind, 64 * 1024)
    if TIMERS.git_blob(bind_data) == TIMERS.BIND_BLOB:
        fixed_bind = TIMERS.patch_bind(bind_data)
    else:
        TIMERS.original_bind(bind_data)
        fixed_bind = bind_data
    send_data, send_mode = regular(send, 64 * 1024)
    if TIMERS.git_blob(send_data) == SEND_BLOB:
        fixed_send = send_data.replace(SEND_SETUP_OLD, SEND_SETUP_NEW, 1).replace(SEND_FILL_OLD, SEND_FILL_NEW, 1)
        original_send(fixed_send)
    else:
        original_send(send_data)
        fixed_send = send_data
    expected_test = TIMERS.test_source()
    test_mode = 0o644
    if test.exists() or test.is_symlink():
        captured_test, test_mode = regular(test, 256 * 1024)
        if captured_test != expected_test:
            raise ValueError('Refusing an unrelated server timer test destination')
    # Validate every existing input before writing any owned source file.
    if fixed_bind != bind_data:
        replace_owned(bind, fixed_bind, bind_mode)
    if fixed_send != send_data:
        replace_owned(send, fixed_send, send_mode)
    if not test.exists():
        replace_owned(test, expected_test, test_mode)
    verify(source, revision)
    print('Verified exact AWG server timer, UDP control and padding corrections:', revision)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--verify', action='store_true')
    arguments = parser.parse_args()
    (verify if arguments.verify else prepare)(arguments.source, arguments.revision)
