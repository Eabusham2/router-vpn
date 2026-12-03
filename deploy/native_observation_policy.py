"""Project the closed shared observation and connection policy sources."""
from pathlib import Path
import hashlib

ROOT = Path(__file__).resolve().parents[1]
RELATIVE = 'experimental/libbox/routervpn/common/observation_context.go'
SOURCES = ('observation_context.go', 'connection_options.go', 'custom_transports.go')


def inputs():
    return [Path(__file__).resolve(), *(ROOT/'internal/common'/name for name in SOURCES)]


def rewrite(raw):
    return raw.replace(b'"router-vpn/internal/common"',
                       b'"github.com/sagernet/sing-box/experimental/libbox/routervpn/common"')


def copies():
    result = {}
    for name in SOURCES:
        source = ROOT/'internal/common'/name
        if source.is_symlink() or not source.is_file():
            raise ValueError('Native observation classifier lost its original source')
        result[(Path(RELATIVE).parent/name).as_posix()] = source.read_bytes()
    return result


def destination(vendor, relative=RELATIVE):
    if relative not in {(Path(RELATIVE).parent/name).as_posix() for name in SOURCES}:
        raise ValueError('Undeclared native common policy destination')
    vendor = vendor.resolve()
    target = vendor/relative
    for parent in (target, *target.parents):
        if parent == vendor:
            break
        if parent.is_symlink():
            raise ValueError('Linked native observation classifier destination')
    if not target.resolve().is_relative_to(vendor):
        raise ValueError('Native observation classifier escaped its checkout')
    if target.parent.exists() and any(path.name not in SOURCES for path in target.parent.glob('*.go')):
        raise ValueError('Native observation policy contains undeclared common sources')
    return target


def prepare(vendor):
    targets = []
    for relative, raw in copies().items():
        target = destination(vendor, relative)
        if target.exists() and (not target.is_file() or target.read_bytes() != raw):
            raise ValueError('Native observation classifier differs from its original source')
        targets.append((target, raw))
    for target, raw in targets:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)


def verify(vendor):
    result = {}
    for relative, raw in copies().items():
        target = destination(vendor, relative)
        if not target.is_file() or target.read_bytes() != raw:
            raise ValueError('Native observation classifier is missing or modified')
        result[relative] = hashlib.sha256(raw).hexdigest()
    return result
