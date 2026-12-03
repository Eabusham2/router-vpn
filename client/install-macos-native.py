#!/usr/bin/env python3
"""Transactional fixed-install macOS application and owned launch supervisor.

The Go installer utility validates the root-owned Python runtime before this
module executes with privilege. File copying, inode capture and installation
locks reuse the executable-tested Linux transaction primitives. Only the
macOS launchd integration below can dispatch platform commands.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
import errno
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import pwd
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

SPEC = importlib.util.spec_from_file_location('routervpn_install_files', Path(__file__).with_name('install-linux-native.py'))
FILES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FILES)
GENERATION_SPEC = importlib.util.spec_from_file_location('routervpn_install_generation', Path(__file__).with_name('install-macos-generation.py'))
GENERATION = importlib.util.module_from_spec(GENERATION_SPEC)
GENERATION_SPEC.loader.exec_module(GENERATION)
CAPABILITY_SPEC = importlib.util.spec_from_file_location('routervpn_install_capability', Path(__file__).resolve().parents[1]/'modes/darwin_install_capability.py')
CAPABILITY = importlib.util.module_from_spec(CAPABILITY_SPEC)
CAPABILITY_SPEC.loader.exec_module(CAPABILITY)
ROOT = Path('/opt/router-vpn-client')
LABEL = 'com.routervpn.client'
PLIST = '/Library/LaunchDaemons/' + LABEL + '.plist'
CODE_TREES = {'client', 'modes', 'runtime', 'RouterVPN.app'}
CODE_FILES = FILES.CODE_FILES - {'router-vpn-app', 'router-vpn.desktop', 'router-vpn.png'}
REQUIRED = {'router-vpn-client', 'router-vpn-dns', 'router-vpn-start-layer-relay',
            'router-vpn-update', 'modes.json', 'logical-modes.json', 'ROUTER-VPN-SOURCE.json'}
NATIVE_MACOS = sys.platform == 'darwin'
QUARANTINE_NAME = b'com.apple.quarantine'
QUARANTINE_LIMIT = 65536


class NativeQuarantine:
    """Copy only download provenance through retained Darwin descriptors.

    CPython's os xattr methods are Linux-only. Darwin's fixed libSystem API
    takes two additional position/options arguments; neither may be omitted.
    https://github.com/apple-oss-distributions/xnu/blob/43a90889846e00bfb5cf1d255cdc0a701a1e05a4/bsd/sys/xattr.h
    """
    def __init__(self):
        self.library = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
        arguments = [ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p,
                     ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
        self.library.fgetxattr.argtypes = arguments
        self.library.fgetxattr.restype = ctypes.c_ssize_t
        self.library.fsetxattr.argtypes = arguments
        self.library.fsetxattr.restype = ctypes.c_int

    def read(self, descriptor):
        ctypes.set_errno(0)
        size = self.library.fgetxattr(descriptor, QUARANTINE_NAME, None, 0, 0, 0)
        if size < 0:
            error = ctypes.get_errno()
            # ENOATTR is Darwin's only absent-attribute result. A denied,
            # unsupported or failed read never means quarantine was absent.
            if error == getattr(errno, 'ENOATTR', 93):
                return None
            raise OSError(error or errno.EIO, 'Cannot capture download quarantine')
        if size > QUARANTINE_LIMIT:
            raise ValueError('Download quarantine exceeds its bounded capture')
        buffer = ctypes.create_string_buffer(max(1, size))
        ctypes.set_errno(0)
        actual = self.library.fgetxattr(descriptor, QUARANTINE_NAME, buffer, len(buffer), 0, 0)
        if actual < 0:
            raise OSError(ctypes.get_errno() or errno.EIO, 'Cannot read captured download quarantine')
        if actual != size:
            raise ValueError('Download quarantine changed during capture')
        return buffer.raw[:actual]

    def write(self, descriptor, value):
        if type(value) is not bytes or len(value) > QUARANTINE_LIMIT:
            raise ValueError('Invalid captured download quarantine')
        buffer = ctypes.create_string_buffer(value, max(1, len(value)))
        ctypes.set_errno(0)
        if self.library.fsetxattr(descriptor, QUARANTINE_NAME, buffer, len(value), 0, 0) != 0:
            raise OSError(ctypes.get_errno() or errno.EIO, 'Cannot preserve download quarantine')
        if self.read(descriptor) != value:
            raise ValueError('Installed download quarantine did not read back exactly')


def quarantine_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_nlink)


@contextmanager
def quarantine_object(path, *, output=False):
    """Open each ancestor and the final object without following a symlink."""
    path = Path(os.path.abspath(path))
    retained = [os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)]
    try:
        for part in path.parts[1:-1]:
            retained.append(os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                    dir_fd=retained[-1]))
        parent = retained[-1]
        before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        directory = stat.S_ISDIR(before.st_mode)
        if not directory and (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1):
            raise ValueError('Download quarantine object is linked or nonregular')
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        if directory:
            flags |= os.O_DIRECTORY
        descriptor = os.open(path.name, flags, dir_fd=parent)
        retained.append(descriptor)
        opened = os.fstat(descriptor)
        if quarantine_identity(before) != quarantine_identity(opened) or before.st_ctime_ns != opened.st_ctime_ns:
            raise ValueError('Download quarantine object changed during capture')
        if output and (opened.st_uid != 0 or opened.st_gid != 0 or opened.st_mode & 0o022):
            raise ValueError('Download quarantine output is not protected installation code')
        yield descriptor
        actual = os.fstat(descriptor)
        named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if quarantine_identity(opened) != quarantine_identity(actual) or quarantine_identity(opened) != quarantine_identity(named):
            raise ValueError('Download quarantine object changed during preservation')
        # Setting the output attribute deliberately changes ctime. The input
        # must remain exactly the captured object, including its metadata.
        if not output and (opened.st_ctime_ns != actual.st_ctime_ns or opened.st_ctime_ns != named.st_ctime_ns):
            raise ValueError('Download quarantine input changed during preservation')
    finally:
        for descriptor in reversed(retained):
            os.close(descriptor)


def preserve_download_quarantine(source, stage):
    attributes = NativeQuarantine()
    code_paths = [stage]
    for name in sorted(CODE_TREES | CODE_FILES):
        target = stage/name
        if not target.exists():
            continue
        code_paths.extend([target, *target.rglob('*')] if target.is_dir() else [target])
    for path in code_paths:
        original = source/path.relative_to(stage)
        with quarantine_object(original) as incoming, quarantine_object(path, output=True) as outgoing:
            quarantine = attributes.read(incoming)
            if quarantine is None:
                continue
            attributes.write(outgoing, quarantine)
            if attributes.read(incoming) != quarantine:
                raise ValueError('Download quarantine input changed before installation')


def validate_acl_buffer(data, private):
    # Apple's ATTR_CMN_EXTENDED_SECURITY contains an attrreference followed by
    # kauth_filesec. Read-only public ACLs and deny ACEs remain compatible;
    # private data cannot acquire an extra reader through an ACL grant.
    # https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/kauth.h
    if len(data) < 12:
        raise ValueError('Short native permission readback')
    total, relative, length = struct.unpack_from('<IiI', data)
    start = 4 + relative
    if not 12 <= total <= len(data) or not 12 <= start <= total or length > total-start:
        raise ValueError('Invalid native permission bounds')
    if length == 0:
        return
    security = data[start:start+length]
    if length < 44 or struct.unpack_from('<I', security)[0] != 0x012cc16d:
        raise ValueError('Invalid native permission record')
    count = struct.unpack_from('<I', security, 36)[0]
    if count == 0xffffffff and length == 44:
        return
    if count > 128 or length != 44+24*count:
        raise ValueError('Invalid native permission entry count')
    read_only = sum(1 << bit for bit in (1, 3, 7, 9, 11, 20, 22, 24))
    for index in range(count):
        flags, rights = struct.unpack_from('<II', security, 44+24*index+16)
        kind = flags & 15
        if kind == 1:
            if rights & ~read_only or private and rights:
                raise ValueError('Privileged installation ACL grants extra mutation or private-data access')
        elif kind != 2:
            raise ValueError('Unsupported native permission entry')


class NativeAttributes(ctypes.Structure):
    _fields_ = [('count', ctypes.c_uint16), ('reserved', ctypes.c_uint16),
                ('common', ctypes.c_uint32), ('volume', ctypes.c_uint32),
                ('directory', ctypes.c_uint32), ('file', ctypes.c_uint32),
                ('fork', ctypes.c_uint32)]


def check_path_acl(path):
    if not NATIVE_MACOS:
        return
    before = path.lstat()
    library = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    library.getattrlist.argtypes = [ctypes.c_char_p, ctypes.POINTER(NativeAttributes),
                                   ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]
    library.getattrlist.restype = ctypes.c_int
    requested = NativeAttributes(count=5, common=0x00400000)
    buffer = ctypes.create_string_buffer(4096)
    if library.getattrlist(os.fsencode(path), ctypes.byref(requested), buffer, len(buffer), 1) != 0:
        raise OSError(ctypes.get_errno(), 'Cannot capture installed native ACL authority')
    validate_acl_buffer(buffer.raw, private=not before.st_mode & 0o077)
    after = path.lstat()
    identity = lambda info: (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mode,
                             info.st_uid, info.st_gid, info.st_nlink)
    if identity(before) != identity(after):
        raise ValueError('Native installation authority changed during ACL readback')


file_ordinary = FILES.ordinary


def platform_ordinary(path, *, directory=False, trusted=False):
    info = file_ordinary(path, directory=directory, trusted=trusted)
    if trusted:
        check_path_acl(path)
    return info


# The reusable file transaction calls this for protected directories, locks and
# system integration writes. User-supplied package input is copied into fresh
# files; it is never promoted merely because its original metadata looks safe.
FILES.ordinary = platform_ordinary


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('Duplicate installation identity field')
        value[key] = item
    return value


def owner_uid(path, installing_uid):
    if not path.exists() and not path.is_symlink():
        return installing_uid
    info = FILES.ordinary(path, trusted=True)
    if info.st_mode & 0o077 or info.st_size > 1024:
        raise ValueError('Unsafe existing controller owner record')
    record = json.loads(path.read_text(), object_pairs_hook=unique_object)
    if not isinstance(record, dict) or set(record) != {'schema', 'caller_uid'} or record['schema'] != 1 or type(record['caller_uid']) is not int or not 0 < record['caller_uid'] < 2**32-1:
        raise ValueError('Invalid existing controller owner record')
    pwd.getpwuid(record['caller_uid'])
    return record['caller_uid']


def run(arguments, *, check=True):
    return subprocess.run(list(map(str, arguments)), check=check, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C',
                               'HOME': '/var/root', 'PYTHONNOUSERSITE': '1',
                               'DYLD_FALLBACK_LIBRARY_PATH': '/usr/lib',
                               'DYLD_FALLBACK_FRAMEWORK_PATH': '/System/Library/Frameworks'}, timeout=120)


def launch_definition():
    return plistlib.dumps({
        'Label': LABEL,
        'ProgramArguments': [str(ROOT/'router-vpn-client'), '--macos-controller-supervisor'],
        'WorkingDirectory': str(ROOT),
        'RunAtLoad': True, 'KeepAlive': True, 'ThrottleInterval': 10,
        'ProcessType': 'Background', 'Umask': 0o077,
    }, fmt=plistlib.FMT_XML, sort_keys=True)


class LaunchIntegration(FILES.SystemIntegration):
    def __init__(self, filesystem=Path('/'), command=run, reassert=CAPABILITY.run_reassert):
        super().__init__(filesystem, command)
        self.loaded_before = False
        self.stopped_before = False
        self.started_new = False
        self.prepared = False
        self.reassert = reassert
        self.reassert_receipt = None

    def loaded(self):
        result = self.run(['/bin/launchctl', 'print', 'system/' + LABEL], check=False)
        if result.returncode == 0:
            return True
        # Unknown service is distinct from failed domain access or a broken
        # launchd connection. Do not interpret arbitrary errors as inactivity.
        if result.returncode == 113 and 'Could not find service' in result.stderr and LABEL in result.stderr:
            return False
        raise RuntimeError('Cannot determine the existing AI-Board-VPN launchd owner')

    def prepare(self, root):
        self.loaded_before = self.loaded()
        existing = self.path(PLIST)
        if existing.exists() or existing.is_symlink():
            FILES.ordinary(existing, trusted=True)
            definition = plistlib.loads(existing.read_bytes())
            if definition.get('Label') != LABEL or definition.get('ProgramArguments') != launch_definition_arguments():
                raise RuntimeError('Stop and remove the legacy AI-Board-VPN controller service before native installation; its live tunnel cannot be adopted by this installer.')
        elif self.loaded_before:
            raise RuntimeError('An unrecognized launchd service owns the AI-Board-VPN label')
        self.prepared = True
        if self.loaded_before:
            # The caller holds installation EX. A valid new supervisor cannot
            # have an active child without its shared lock, so this is idle.
            self.run(['/bin/launchctl', 'bootout', 'system/' + LABEL])
            self.stopped_before = True
            self.join_supervisor(root)

    def join_supervisor(self, root):
        path = root.with_name(root.name + '.supervisor.lock')
        if not path.exists():
            return
        descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            named = FILES.ordinary(path, trusted=True)
            actual = os.fstat(descriptor)
            if (named.st_dev, named.st_ino) != (actual.st_dev, actual.st_ino) or actual.st_mode & 0o077:
                raise ValueError('The supervisor lock changed or has unsafe permissions')
            deadline = time.monotonic() + 8
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError('The captured idle supervisor has not finished shutdown')
                    time.sleep(0.025)
        finally:
            os.close(descriptor)

    def install(self, root, install_descriptor):
        self.write(PLIST, launch_definition(), 0o600)
        self.run(['/usr/bin/plutil', '-lint', self.path(PLIST)])
        # Registration precedes the final protection transaction. The actual
        # supervisor takes installation SH before identity, reassert or socket
        # creation; this caller retains EX until the whole transaction joins.
        self.started_new = True
        self.run(['/bin/launchctl', 'bootstrap', 'system', self.path(PLIST)])
        if not self.loaded():
            raise RuntimeError('The installed supervisor did not enter its launchd domain')
        self.reassert_receipt = self.reassert(root, install_descriptor)
        if (type(self.reassert_receipt) is not dict or set(self.reassert_receipt) != {'joined', 'mutation_possible'} or
                self.reassert_receipt['joined'] is not True or type(self.reassert_receipt['mutation_possible']) is not bool):
            raise CAPABILITY.RetainedAuthorityError('The original reassert borrower has no exact joined receipt')

    def retire_new(self, root):
        if self.started_new and self.loaded():
            self.run(['/bin/launchctl', 'bootout', 'system/' + LABEL])
            self.join_supervisor(root)

    def restore(self):
        for target, previous in reversed(self.previous):
            if previous is None:
                target.unlink(missing_ok=True)
            else:
                data, mode = previous
                descriptor, temporary = tempfile.mkstemp(prefix='.routervpn-rollback-', dir=target.parent)
                try:
                    with os.fdopen(descriptor, 'wb') as output:
                        output.write(data); output.flush(); os.fsync(output.fileno())
                        os.fchmod(output.fileno(), mode); os.fchown(output.fileno(), 0, 0)
                    os.replace(temporary, target)
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
        if self.stopped_before:
            self.run(['/bin/launchctl', 'bootstrap', 'system', self.path(PLIST)])
            if not self.loaded():
                raise RuntimeError('The previous supervisor was not restored')


def launch_definition_arguments():
    return [str(ROOT/'router-vpn-client'), '--macos-controller-supervisor']


class NativeProcessBSDInfo(ctypes.Structure):
    # Darwin's public PROC_PIDTBSDINFO ABI, including the native start time.
    # https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/proc_info.h
    _fields_ = [(name, ctypes.c_uint32) for name in (
        'pbi_flags', 'pbi_status', 'pbi_xstatus', 'pbi_pid', 'pbi_ppid',
        'pbi_uid', 'pbi_gid', 'pbi_ruid', 'pbi_rgid', 'pbi_svuid', 'pbi_svgid', 'rfu_1')]
    _fields_ += [('pbi_comm', ctypes.c_char * 16), ('pbi_name', ctypes.c_char * 32)]
    _fields_ += [(name, ctypes.c_uint32) for name in (
        'pbi_nfiles', 'pbi_pgid', 'pbi_pjobc', 'e_tdev', 'e_tpgid')]
    _fields_ += [('pbi_nice', ctypes.c_int32), ('pbi_start_tvsec', ctypes.c_uint64),
                ('pbi_start_tvusec', ctypes.c_uint64)]


def native_process_library():
    if sys.platform != 'darwin':
        raise RuntimeError('Actual macOS process identity is required')
    if ctypes.sizeof(NativeProcessBSDInfo) != 136 or any(
            getattr(NativeProcessBSDInfo, name).offset != offset for name, offset in (
                ('pbi_status', 4), ('pbi_pid', 12), ('pbi_start_tvsec', 120), ('pbi_start_tvusec', 128))):
        raise RuntimeError('Native process identity ABI is not the documented Darwin layout')
    library = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
    library.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
    library.proc_listallpids.restype = ctypes.c_int
    library.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    library.proc_pidpath.restype = ctypes.c_int
    library.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    library.proc_pidinfo.restype = ctypes.c_int
    return library


def native_process_state(library, pid):
    info = NativeProcessBSDInfo()
    ctypes.set_errno(0)
    # Nonzero arg explicitly includes zombie processes, rather than treating
    # failure to resolve their executable vnode as evidence of absence.
    size = library.proc_pidinfo(pid, 3, 1, ctypes.byref(info), ctypes.sizeof(info))
    error = ctypes.get_errno()
    if size == 0 and error == errno.ESRCH:
        return None
    if size != ctypes.sizeof(info):
        raise RuntimeError('Cannot capture native process state '
                           f'(pid={pid}, errno={error}, result={size}, expected={ctypes.sizeof(info)})')
    if info.pbi_pid != pid or not 1 <= info.pbi_status <= 5 or not info.pbi_start_tvsec or info.pbi_start_tvusec >= 1000000:
        raise RuntimeError(f'Native process state is malformed (pid={pid}, returned_pid={info.pbi_pid}, status={info.pbi_status})')
    return (info.pbi_pid, info.pbi_start_tvsec, info.pbi_start_tvusec, info.pbi_status)


def native_process_path(library, pid):
    buffer = ctypes.create_string_buffer(4096)
    ctypes.set_errno(0)
    size = library.proc_pidpath(pid, buffer, len(buffer))
    error = ctypes.get_errno()
    if size >= len(buffer):
        raise RuntimeError(f'Native executable identity was truncated (pid={pid}, result={size})')
    return (os.fsdecode(buffer.raw[:size]) if size > 0 else None, error, size)


class NativeExecutableUnresolved(RuntimeError):
    def __init__(self, pid, captured, execution, error, size):
        super().__init__('Cannot prove the previous native processes have exited '
                         f'(pid={pid}, errno={error}, result={size}, status={captured[3]})')
        self.pid, self.captured, self.execution = pid, captured, execution


class LinkedImageSamePathExecUnresolved(RuntimeError):
    """A changed exec version without a changed path still refuses installation."""

    def __init__(self, pid, detail):
        super().__init__(detail)
        self.pid = pid


def native_executable(library, pid, *, capture_generation=False, generation_fence=None):
    path, error, size = native_process_path(library, pid)
    if path is not None:
        return path
    if error not in (errno.ENOENT, errno.ESRCH):
        raise RuntimeError('Cannot prove the previous native processes have exited '
                           f'(pid={pid}, errno={error}, result={size})')
    # XNU can fail a live process's executable-vnode lookup with ENOENT or
    # ESRCH. Neither path result grants absence. proc_pidinfo independently
    # proves disappearance, or the same PID/start-time must reach SZOMB.
    # https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/proc_info.c
    captured = native_process_state(library, pid)
    if captured is None:
        return None
    execution = None
    if generation_fence is not None:
        initial, execution = generation_fence
        if initial[:3] != captured[:3]:
            raise RuntimeError(f'Native process identity changed before executable capture (pid={pid})')
    elif capture_generation and captured[3] != 5:
        execution = GENERATION.IMAGE.native_unique(library, pid)
    for attempt in range(3):
        path, error, size = native_process_path(library, pid)
        current = native_process_state(library, pid)
        if current is None:
            return None
        if captured[:3] != current[:3] or captured[3] == 5 and current[3] != 5:
            raise RuntimeError(f'Native process identity changed during executable capture (pid={pid})')
        if current[3] == 5:
            return None
        if path is not None:
            return path
        if error not in (errno.ENOENT, errno.ESRCH):
            break
        if attempt < 2:
            time.sleep(0.01)
    if error not in (errno.ENOENT, errno.ESRCH):
        raise RuntimeError('Cannot prove the previous native processes have exited '
                           f'(pid={pid}, errno={error}, result={size}, status={current[3]})')
    raise NativeExecutableUnresolved(pid, captured, execution, error, size)


def running_executables(generation=None):
    if generation is None:
        return running_executables_once(generation)
    # A witnessed live exec transition or an empty ESRCH image query with
    # unchanged live fences invalidates the whole scan. Retain the same
    # installation scope, but capture every PID and image
    # afresh; no partial paths or earlier foreign-image decisions are reused.
    # Other unknown, disappeared, explicit denial, matching and malformed
    # identities fail immediately; persistent ESRCH fails at the same bound.
    # No native query or outer operation deadline is renewed.
    for attempt in range(3):
        try:
            return running_executables_once(generation)
        except GENERATION.IMAGE.MainImageCaptureRetry:
            if attempt == 2:
                raise


def running_executables_once(generation=None):
    # Apple libproc returns a PID count here (not the byte count returned by
    # proc_listpids). Paths come from the kernel, not mutable argv or ps text.
    # https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/libproc/libproc.c
    library = native_process_library()
    if generation is not None:
        generation.verify()
    for attempt in range(4):
        ctypes.set_errno(0)
        count = library.proc_listallpids(None, 0)
        count_error = ctypes.get_errno()
        if not 0 < count < 1000000:
            raise RuntimeError(f'Cannot bound the native process inventory (count={count}, errno={count_error})')
        array = (ctypes.c_int * (count + 128))()
        ctypes.set_errno(0)
        actual = library.proc_listallpids(array, ctypes.sizeof(array))
        inventory_error = ctypes.get_errno()
        if 0 < actual < len(array):
            break
    else:
        raise RuntimeError('Cannot capture the complete native process inventory after 4 attempts '
                           f'(count={actual}, capacity={len(array)}, errno={inventory_error})')
    paths = []
    for pid in array[:actual]:
        if pid <= 0:
            continue
        if generation is None:
            path = native_executable(library, pid)
        else:
            # Retain the live process birth and exec generation before the first
            # pathname. An exec between a path read and its first fence would
            # otherwise bind an old pathname to a newer, fully stable image.
            before = native_process_state(library, pid)
            if before is None or before[3] == 5:
                terminal = native_process_state(library, pid)
                if terminal is None or before is not None and terminal[:3] == before[:3] and terminal[3] == 5:
                    continue
                raise RuntimeError(f'Native process identity changed before executable capture (pid={pid})')
            execution = GENERATION.IMAGE.native_unique(library, pid)
            try:
                path = native_executable(library, pid, generation_fence=(before, execution))
            except NativeExecutableUnresolved as unresolved:
                try:
                    identity = GENERATION.IMAGE.main_image_identity(library, pid, native_process_state)
                except GENERATION.IMAGE.MainImageCodeDirectoryUnavailable as unavailable:
                    identity = unavailable.identity
                if ((identity['pid'], identity['start_seconds'], identity['start_microseconds']) != unresolved.captured[:3] or
                        (identity['uniqueid'], identity['idversion'], identity['main_uuid']) != unresolved.execution):
                    raise RuntimeError('Unresolved native image changed its captured process or exec generation')
                generation.require_foreign_image(identity)
                # This is an independently identified live image outside this
                # complete original generation, not process absence. Unknown
                # identity and any matching copied/unlinked image still refuse.
                continue
            if path is not None:
                # A renamed or relocated linked copy is still an owned image.
                # Bind the resolved pathname to one live exec around the actual
                # kernel image query; pathname spelling alone grants no exclusion.
                try:
                    identity = GENERATION.IMAGE.main_image_identity(library, pid, native_process_state)
                except GENERATION.IMAGE.MainImageCodeDirectoryUnavailable as unavailable:
                    identity = unavailable.identity
                after_path = native_executable(library, pid)
                after = native_process_state(library, pid)
                if after is None:
                    continue
                image_process = (identity['pid'], identity['start_seconds'], identity['start_microseconds'])
                if not before[:3] == image_process == after[:3]:
                    raise RuntimeError(f'Linked native image changed its captured process birth (pid={pid})')
                if after[3] == 5:
                    continue
                image_execution = (identity['uniqueid'], identity['idversion'], identity['main_uuid'])
                final_execution = GENERATION.IMAGE.native_unique(library, pid)
                if image_execution != execution or final_execution != execution or path != after_path:
                    same_instance = execution[0] == image_execution[0] == final_execution[0]
                    new_version = execution[1] != final_execution[1]
                    at_boundary = image_execution in (execution, final_execution)
                    linked_paths = all(value is not None and os.path.isabs(value) and '\0' not in value
                                       for value in (path, after_path))
                    detail = (f'Linked native image changed its captured exec or path (pid={pid}, '
                              f'same_instance={same_instance}, new_version={new_version}, '
                              f'image_at_boundary={at_boundary}, same_path={path == after_path}, '
                              f'valid_linked_paths={linked_paths})')
                    # A new linked path AND a new kernel exec version on this
                    # same live process independently witness an exec. The
                    # fenced image must be one of those two exact executions,
                    # and even a transient matching original still refuses.
                    if same_instance and new_version and at_boundary and linked_paths:
                        if path == after_path:
                            raise LinkedImageSamePathExecUnresolved(pid, detail)
                        generation.require_foreign_image(
                            identity)
                        raise GENERATION.IMAGE.MainImageGenerationChanged(detail)
                    raise RuntimeError(detail)
                generation.require_foreign_image(
                    identity)
        if path is not None:
            paths.append(path)
    if generation is not None:
        generation.verify()
    return paths


def reject_running_previous(root, process_reader=running_executables):
    for executable in process_reader():
        if executable.startswith(str(root) + '/') or executable == '/usr/local/bin/router-vpn-client':
            raise RuntimeError('Close AI-Board-VPN and its previous owned native processes before upgrading.')


def stage_application(source, root, stage, installing_uid, python):
    captured = FILES.ordinary(source, directory=True)
    if root.exists() or root.is_symlink():
        FILES.ordinary(root, directory=True, trusted=True)
    for name in CODE_TREES | REQUIRED:
        FILES.ordinary(source/name, directory=name in CODE_TREES)
    for name in sorted(CODE_TREES | CODE_FILES):
        if (source/name).exists() or (source/name).is_symlink():
            FILES.copy_checked(source/name, stage/name)
    if root.exists():
        for child in root.iterdir():
            if child.name not in CODE_TREES | CODE_FILES:
                FILES.copy_checked(child, stage/child.name, private=True)
    for name in ('client.json', 'routers.json', 'generated'):
        if not (stage/name).exists():
            FILES.copy_checked(source/name, stage/name, private=True)
    FILES.validate_config(stage/'client.json', root)
    selected_uid = owner_uid(root/'controller-owner.json', installing_uid)
    record = stage/'controller-owner.json'
    record.write_text(json.dumps({'schema': 1, 'caller_uid': selected_uid}, sort_keys=True) + '\n')
    os.chown(record, 0, 0); record.chmod(0o600)
    tools = stage/'bin'
    if not tools.exists():
        tools.mkdir(mode=0o700); os.chown(tools, 0, 0)
    wrapper = tools/'python3'
    if wrapper.exists():
        FILES.ordinary(wrapper, trusted=True)
    wrapper.write_text('#!/bin/sh\n'
                       'DYLD_FALLBACK_LIBRARY_PATH=/usr/lib\n'
                       'DYLD_FALLBACK_FRAMEWORK_PATH=/System/Library/Frameworks\n'
                       'export DYLD_FALLBACK_LIBRARY_PATH DYLD_FALLBACK_FRAMEWORK_PATH\n'
                       'exec ' + shlex.quote(str(python)) + ' -BEsS "$@"\n')
    os.chown(wrapper, 0, 0); wrapper.chmod(0o700)
    for name in REQUIRED & {'router-vpn-client', 'router-vpn-dns', 'router-vpn-start-layer-relay', 'router-vpn-update'}:
        if not os.access(stage/name, os.X_OK):
            raise ValueError('Required native executable is not executable: ' + name)
    if not os.access(stage/'RouterVPN.app/Contents/MacOS/RouterVPN', os.X_OK):
        raise ValueError('The native AppKit executable is missing')
    # File copying must not remove an existing macOS download quarantine.
    # Codesign verifies bytes; Gatekeeper/notarization remain separate OS
    # decisions. Copy only that provenance attribute, never arbitrary ACLs or
    # extended metadata from the caller's extracted package.
    if sys.platform == 'darwin':
        preserve_download_quarantine(source, stage)
    # New files may inherit ACLs from their parent even though copying omitted
    # source ACLs. Inspect the complete staged authority before any execution.
    for path in [stage, *stage.rglob('*')]:
        FILES.ordinary(path, directory=path.is_dir(), trusted=True)
    after = FILES.ordinary(source, directory=True)
    if (captured.st_dev, captured.st_ino, captured.st_mtime_ns, captured.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError('The source package changed during installation capture')


def verify_runtimes(stage, python):
    for flag in ('--verify-native-runtime', '--verify-amnezia-runtime'):
        run([stage/'router-vpn-client', flag, stage])
    run([python, '-BEsS', stage/'client/verify-bundled-xray.py', stage/'runtime/xray'])
    for path in ('RouterVPN.app', 'router-vpn-client', 'router-vpn-dns', 'router-vpn-start-layer-relay', 'router-vpn-update'):
        run(['/usr/bin/codesign', '--verify', '--deep', '--strict', stage/path])


def install(source, installing_uid, python, *, root=ROOT, integration=None, verifier=verify_runtimes,
            process_reader=running_executables):
    if os.geteuid() != 0 or type(installing_uid) is not int or not 0 < installing_uid < 2**32-1:
        raise PermissionError('Run the native installer from your normal user account and approve sudo.')
    pwd.getpwuid(installing_uid)
    integration = integration if integration is not None else LaunchIntegration()
    with FILES.installation_lock(root) as install_descriptor:
        prefix = '.' + root.name + '.install-'
        pending = list(root.parent.glob(prefix + '*'))
        if pending:
            raise RuntimeError('An interrupted native installation needs recovery; retained files: ' + ', '.join(map(str, pending)))
        with GENERATION.previous_generation(root, CODE_TREES, CODE_FILES, FILES.ordinary) as generation:
            install_generation(source, installing_uid, python, root, integration, verifier, process_reader, generation, install_descriptor)


def install_generation(source, installing_uid, python, root, integration, verifier, process_reader, generation, install_descriptor):
    # The caller retains the original installation EX lock and prior receipt
    # through this complete root/receipt/service transaction.
    prefix = '.' + root.name + '.install-'
    temporary = Path(tempfile.mkdtemp(prefix=prefix, dir=root.parent))
    stage, previous = temporary/'new', temporary/'previous'
    prepared_receipt, previous_receipt = temporary/'new-generation.json', temporary/'previous-generation.json'
    installed_receipt = GENERATION.receipt_path(root)
    stage.mkdir(mode=0o700); os.chown(stage, 0, 0)
    promoted, receipt_promoted = False, False
    try:
        with GENERATION.current_legacy_generation(root, CODE_TREES, CODE_FILES, FILES.ordinary, generation) as original:
            stage_application(source, root, stage, installing_uid, python)
            verifier(stage, python)
            GENERATION.write_prepared(stage, root, prepared_receipt, CODE_TREES, CODE_FILES, FILES.ordinary)
            integration.prepare(root)
            with GENERATION.capture_receipt(stage, CODE_TREES, CODE_FILES, FILES.ordinary,
                                            path=prepared_receipt, target_root=root) as prepared:
                images = GENERATION.InstallationImages([prepared] + ([original] if original is not None else []))
                reader = (lambda: running_executables(images)) if process_reader is running_executables else process_reader
                reject_running_previous(root, reader)
                images.verify()
            if generation is None and (installed_receipt.exists() or installed_receipt.is_symlink()):
                raise ValueError('A managed receipt appeared during the original legacy installation')
        if root.exists():
            os.rename(root, previous)
        os.rename(stage, root)
        promoted = True
        root.chmod(0o755)
        if generation is not None:
            os.rename(installed_receipt, previous_receipt)
        os.rename(prepared_receipt, installed_receipt)
        receipt_promoted = True
        with GENERATION.capture_receipt(root, CODE_TREES, CODE_FILES, FILES.ordinary) as installed:
            installed.verify()
        integration.install(root, install_descriptor)
        try:
            with GENERATION.capture_receipt(root, CODE_TREES, CODE_FILES, FILES.ordinary) as installed:
                installed.verify()
        except BaseException as source_error:
            if integration.reassert_receipt['mutation_possible']:
                raise CAPABILITY.RetainedAuthorityError('The post-reassert generation needs recovery without replacing its current protection journal') from source_error
            raise
    except CAPABILITY.RetainedAuthorityError as retained:
        # Never restore a pre-reassert private copy over a possibly live PF
        # reference/journal or an unjoined borrower. Keep both exact generations.
        try:
            integration.retire_new(root)
        except BaseException:
            raise RuntimeError('Native protection recovery retains its current journal and previous bytes at ' + str(temporary)) from retained
        raise RuntimeError('Native protection recovery retains its current journal and previous bytes at ' + str(temporary)) from retained
    except BaseException:
        try:
            if promoted:
                integration.retire_new(root)
                os.rename(root, stage)
            if receipt_promoted:
                os.rename(installed_receipt, prepared_receipt)
            if previous_receipt.exists():
                os.rename(previous_receipt, installed_receipt)
            if previous.exists():
                os.rename(previous, root)
            integration.restore()
        except BaseException as rollback_error:
            raise RuntimeError('Native installation rollback needs recovery; previous bytes retained at ' + str(temporary)) from rollback_error
        shutil.rmtree(temporary)
        raise
    shutil.rmtree(temporary)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--caller-uid', type=int, required=True)
    parser.add_argument('--python', type=Path, required=True)
    arguments = parser.parse_args()
    try:
        if sys.platform != 'darwin' or Path(sys.executable).resolve() != arguments.python.resolve():
            raise ValueError('Use the native controller installer utility and its trusted macOS Python runtime.')
        FILES.ordinary(Path('/opt'), directory=True, trusted=True)
        install(arguments.source.resolve(), arguments.caller_uid, arguments.python)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print('AI-Board-VPN installation failed: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
    print('AI-Board-VPN installed. Its fixed native app is /opt/router-vpn-client/RouterVPN.app.')
    print('Private nodes and settings were preserved; the user-owned GUI uses its authenticated supervisor.')
