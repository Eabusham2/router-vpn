#!/usr/bin/env python3
"""Run the fixed native prefix qualification in the existing Linux CI job.

The successful peer compilation is an input, not a runtime pass. Compilation
keeps the runner's original owner and caches. A separate privileged owner
copies the compiled inputs and owns the isolated runtime and its retirement.
--verify-output only reads evidence; it never executes an artifact.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import select
import signal
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time

CASES = (
    "packet_wg_server", "packet_wg_compare",
    "packet_awg2_fast_server", "packet_awg2_fast_compare",
    "packet_awg2_strong_server", "packet_awg2_strong_compare",
    "retained_ss_packet_server", "retained_ss_packet_compare",
    "mixed_hy2_ss_server", "mixed_hy2_ss_compare",
    "mixed_hy2_hy2_server", "mixed_hy2_hy2_compare",
    "retained_hy2_packet_server", "retained_hy2_packet_compare",
    "ss_entry_server", "ss_entry_compare", "hy2_entry_server", "hy2_entry_compare",
    "ss_entry_packet_server", "ss_entry_packet_compare",
    "hy2_entry_packet_server", "hy2_entry_packet_compare",
    "proxy_retained_hy2_packet_server", "proxy_retained_hy2_packet_compare",
)
COMPLETE_CASE_CONTRACT = {
    "schema": 1, "case": "wg_hysteria_wg_complete_local", "receipt": "compact-complete.json",
    "execution": "local", "modes": ["wg", "hysteria2", "wg"], "live_prefixes": 3,
    "idle_samples_per_prefix": 6, "transfer_bytes_per_prefix": 65536,
    "startup_tls_probes": {"1.1.1.1": 1, "1.0.0.1": 0},
    "connected_candidate": {"prefix_position": 1, "candidate_mode": "wg", "samples": 50},
}
COMPLETE_SS_CASE_CONTRACT = {
    **COMPLETE_CASE_CONTRACT,
    "case": "wg_hysteria_ss_complete_local", "receipt": "compact-complete-ss.json",
    "modes": ["wg", "hysteria2", "shadowsocks"],
    # Generic Shadowsocks response metadata intentionally omits candidate_mode.
    "connected_candidate": {"prefix_position": 1, "candidate_mode": "", "samples": 50},
}
COMPLETE_SS_ONLY_CASE_CONTRACT = {
    **COMPLETE_SS_CASE_CONTRACT,
    "case": "wg_ss_ss_complete_local", "receipt": "compact-complete-ss-only.json",
    "modes": ["wg", "shadowsocks", "shadowsocks"],
}

COMPLETE_HY2_CASE_CONTRACT = {
    **COMPLETE_CASE_CONTRACT,
    "case": "wg_ss_hysteria_complete_local", "receipt": "compact-complete-hy2.json",
    "modes": ["wg", "shadowsocks", "hysteria2"],
    "connected_candidate": {"prefix_position": 1, "candidate_mode": "hysteria2", "samples": 50},
}
COMPLETE_HY2_RETAINED_CASE_CONTRACT = {
    **COMPLETE_HY2_CASE_CONTRACT,
    "case": "wg_hysteria_hysteria_complete_local", "receipt": "compact-complete-hy2-retained.json",
    "modes": ["wg", "hysteria2", "hysteria2"],
}

COMPLETE_SCOPE = "common complete Local native engine; separate from desktop controller qualification"
TAGS = "with_wireguard,with_gvisor,with_quic,with_utls,with_openvpn,with_purego,routervpn_native_pq"
NATIVE_LIMITS = {"GOMAXPROCS": "1", "GOGC": "40", "GOMEMLIMIT": "256MiB",
                 "CGO_ENABLED": "1", "GOFLAGS": "", "GOTOOLCHAIN": "local", "GOENV": "off"}
PEER_FILES = {
    "source-map.json", "source-tree.json", "evidence/plan.json",
    "evidence/compiler-helper.py", "evidence/owner.json",
    "evidence/original-compiler-start.json", "evidence/original-compiler.log",
    "evidence/original-compiler-join.json", "evidence/compiler-result.json",
    "evidence/awg-compilation.json", "evidence/xray-compilation.json", "evidence/rosenpass-acquisition.json",
    "bin/passive-native-peer", "bin/reference-xray", "bin/reference-rosenpass",
}
PEER_METADATA = tuple(sorted((PEER_FILES - {
    "source-map.json", "source-tree.json", "bin/passive-native-peer", "bin/reference-xray", "bin/reference-rosenpass",
}) | {"package-index.json", "SHA256SUMS"}))
ADAPTER_PATH = "deploy/qualify-native-prefix.py"
OWNER_PATH = "deploy/build-independent-vpn-peers.py"
PREPARER_PATH = "deploy/prepare-native-prefix-qualification.py"
CANCELLED = None

def require(value, message):
    if not value:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def hexsha(value, length=64):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None

def pairs_unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field")
        result[key] = value
    return result

def decode(raw):
    return json.loads(raw, object_pairs_hook=pairs_unique)

def info_record(info):
    return {key: getattr(info, key) for key in
            ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink",
             "st_size", "st_mtime_ns", "st_ctime_ns")}

def read_file(path, *, uid=None, limit=64 << 20):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_uid == (os.geteuid() if uid is None else uid)
            and before.st_size <= limit, "Expected one bounded original regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        require(info_record(os.fstat(stream.fileno())) == info_record(before),
                "Original file changed before reading")
        raw = stream.read(limit + 1)
        require(len(raw) == before.st_size
                and info_record(os.fstat(stream.fileno())) == info_record(before),
                "Original file changed during reading")
    require(info_record(path.lstat()) == info_record(before), "Original path changed after reading")
    return raw, before

def write_bytes(path, raw, *, mode=0o600, uid=None):
    path = Path(path)
    with path.open("xb") as stream:
        stream.write(raw)
        os.fchmod(stream.fileno(), mode)
        if uid is not None:
            os.fchown(stream.fileno(), uid, -1)
    actual, info = read_file(path, uid=uid, limit=max(len(raw), 1))
    require(actual == raw, "Exclusive write readback differs")
    return info_record(info)

def write_json(path, value):
    return write_bytes(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode())

def safe_relative(name):
    path = Path(name)
    return (isinstance(name, str) and name and not path.is_absolute()
            and path.as_posix() == name and all(part not in (".", "..", ".git") for part in path.parts))

def file_inventory(root, *, uid=None):
    result = {}
    for path in sorted(Path(root).rglob("*")):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            require(not path.is_symlink(), "Symlink evidence directory")
            continue
        raw, _ = read_file(path, uid=uid, limit=256 << 20)
        result[path.relative_to(root).as_posix()] = {"bytes": len(raw), "sha256": sha(raw)}
    return result

def load_module(path, expected, name, *, uid=None):
    raw, _ = read_file(path, uid=uid)
    require(sha(raw) == expected, "Current source module hash differs")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    require(read_file(path, uid=uid)[0] == raw, "Current source module changed while loading")
    return module

def verify_source_records(source_map, tree, commit):
    require(tree.get("schema") == 1 and tree.get("source_commit") == commit
            and hexsha(commit, 40) and hexsha(tree.get("source_tree"), 40),
            "Source commit/tree record differs")
    files = tree.get("files")
    require(isinstance(files, dict) and files and
            source_map == {name: row.get("sha256") for name, row in files.items()},
            "Full source map differs")
    root = {}
    for name, row in files.items():
        require(safe_relative(name) and row.get("git_mode") in ("100644", "100755")
                and hexsha(row.get("git_blob"), 40) and hexsha(row.get("sha256"))
                and type(row.get("bytes")) is int and row["bytes"] >= 0,
                "Invalid original Git blob record")
        cursor = root
        parts = Path(name).parts
        for part in parts[:-1]:
            cursor = cursor.setdefault(part, {})
            require(isinstance(cursor, dict), "Conflicting Git path")
        require(parts[-1] not in cursor, "Duplicate Git path")
        cursor[parts[-1]] = (row["git_mode"], row["git_blob"])
    def tree_hash(entries):
        rows = []
        for name, value in entries.items():
            if isinstance(value, dict):
                rows.append((name.encode() + b"/", b"40000 " + name.encode() + b"\0"
                             + bytes.fromhex(tree_hash(value))))
            else:
                mode, blob = value
                rows.append((name.encode(), mode.encode() + b" " + name.encode()
                             + b"\0" + bytes.fromhex(blob)))
        body = b"".join(row[1] for row in sorted(rows))
        return hashlib.sha1(b"tree " + str(len(body)).encode() + b"\0" + body).hexdigest()
    require(tree_hash(root) == tree["source_tree"], "Full original Git tree hash differs")

def checksum_bytes(files, index_raw):
    entries = {name: row["sha256"] for name, row in files.items()}
    entries["package-index.json"] = sha(index_raw)
    return "".join(entries[name] + "  " + name + "\n" for name in sorted(entries)).encode("ascii")

def validate_join(owner, record, plan_raw, driver_sha, log_raw):
    owner.accepted_join(record)
    require(record.get("plan_sha256") == sha(plan_raw)
            and record.get("driver_sha256") == driver_sha
            and record.get("log_sha256") == sha(log_raw)
            and type(record.get("original_pid")) is int and record["original_pid"] > 0,
            "Original phase join is not bound to its actual plan/driver/log")

def peer_records(owner, raw, source_map_raw, tree_raw, commit, ci=None):
    index_raw = raw["package-index.json"]
    index, plan = decode(index_raw), decode(raw["evidence/plan.json"])
    source_map, tree = decode(source_map_raw), decode(tree_raw)
    verify_source_records(source_map, tree, commit)
    require(index.get("schema") == 1 and index.get("kind") == "routervpn-independent-vpn-peer-compilation"
            and index.get("status") == "passed" and index.get("phase") == "compilation"
            and index.get("runtime_qualified") is False and set(index.get("files", {})) == PEER_FILES
            and index.get("source_commit") == commit and index.get("source_tree") == tree["source_tree"]
            and index.get("source_map_sha256") == sha(source_map_raw)
            and index.get("source_tree_record_sha256") == sha(tree_raw),
            "A complete same-source peer compilation is required")
    require(raw["SHA256SUMS"] == checksum_bytes(index["files"], index_raw),
            "Peer checksum record differs")
    for name, value in raw.items():
        if name in PEER_FILES:
            require(index["files"][name] == {"bytes": len(value), "sha256": sha(value)},
                    "An original peer evidence member changed")
    require(plan.get("schema") == 1 and plan.get("kind") == "routervpn-independent-vpn-peer-ci-compiler"
            and plan.get("source_commit") == commit and plan.get("source_tree") == tree["source_tree"]
            and plan.get("ci") == index.get("ci") and (ci is None or ci == plan["ci"])
            and plan.get("source_map_sha256") == sha(source_map_raw)
            and plan.get("source_tree_record_sha256") == sha(tree_raw)
            and (plan.get("compiler_budget_seconds"), plan.get("root_budget_seconds"),
                 plan.get("termination_grace_seconds")) == (900, 930, 15)
            and plan.get("environment_limits") == owner.LIMITS
            and plan.get("dependency_transport_environment") == owner.TRANSPORT,
            "Original peer plan identity or limits differ")
    helper = raw["evidence/compiler-helper.py"]
    require(sha(helper) == source_map[OWNER_PATH] == plan.get("driver_sha256") == plan.get("owner_sha256"),
            "Peer helper is not the current source")
    block = helper.split(b"# BEGIN ORIGINAL COMPILER OWNER\n", 1)[1].split(
        b"\n# END ORIGINAL COMPILER OWNER", 1)[0]
    require(sha(block) == plan.get("original_owner_body_sha256"), "Original owner body differs")
    join = decode(raw["evidence/original-compiler-join.json"])
    validate_join(owner, join, raw["evidence/plan.json"], sha(helper), raw["evidence/original-compiler.log"])
    start = decode(raw["evidence/original-compiler-start.json"])
    require(start.get("original_pid") == join["original_pid"]
            and start.get("phase_id") == join.get("phase_id")
            and start.get("identity") == join.get("identity")
            and start.get("plan_sha256") == sha(raw["evidence/plan.json"])
            and start.get("driver_sha256") == sha(helper)
            and start.get("argv", [])[1:] == ["-B", str(Path(plan["repo"]) / OWNER_PATH),
                                              str(Path(plan["stage"]) / "plan.json"), sha(raw["evidence/plan.json"])]
            and (start.get("root_budget_seconds"), start.get("termination_grace_seconds")) == (930, 15),
            "Original peer start/join differs")
    result = decode(raw["evidence/compiler-result.json"])
    require(result.get("status") == "passed" and result.get("phase") == "compilation"
            and result.get("runtime_qualified") is False
            and result.get("original_root_join_required") is True
            and result.get("plan_sha256") == sha(raw["evidence/plan.json"])
            and result.get("source_commit") == commit
            and 0 <= result.get("elapsed_seconds", -1) <= 900,
            "Original peer compiler result differs")
    master = decode(raw["evidence/owner.json"])
    require(master.get("current_heavy_lease") is None and
            any(row.get("original_pid") == join["original_pid"] and
                row.get("receipt_sha256") == sha(raw["evidence/original-compiler-join.json"])
                for row in master.get("completed_original_processes", [])),
            "Original peer lease was not released by its actual join")
    for label, member in (("awg", "bin/passive-native-peer"), ("xray", "bin/reference-xray")):
        receipt_raw = raw["evidence/" + label + "-compilation.json"]
        receipt = decode(receipt_raw)
        binary = index["binaries"][label]
        require(result.get(label + "_receipt_sha256") == sha(receipt_raw)
                and receipt.get("phase") == "compilation" and receipt.get("new_compilation") is True
                and receipt.get("runtime_qualified") is False
                and receipt.get("builder_sha256") == source_map["deploy/build-native-runtime.py"] == plan["builder_sha256"]
                and receipt.get("toolchain") == plan["toolchain"]
                and receipt.get("binary_path") == str(Path(plan["work"]) / Path(member).name)
                and binary.get("member") == member and binary.get("receipt_sha256") == sha(receipt_raw)
                and index["files"][member] == {"bytes": receipt["binary_bytes"], "sha256": receipt["binary_sha256"]}
                and binary.get("sha256") == receipt["binary_sha256"],
                "Original peer binary recipe/receipt differs")
        if label == "awg":
            require(receipt.get("helper_source_sha256") == plan["awg_helper_sha256"]
                    and receipt.get("adapter_sha256") == plan["awg_adapter_sha256"]
                    and receipt.get("core_pin") == plan["core_pin"]
                    and receipt.get("readback_inputs") == plan.get("awg_readback_inputs"), "Original AWG policy differs")
        else:
            require(receipt.get("status") == "passed" and receipt.get("xray_pin") == plan["xray_pin"]
                    and receipt.get("server_policy_sha256") == plan["xray_server_policy_sha256"]
                    and receipt.get("policy_sources") == plan["xray_policy_sources"], "Original Xray policy differs")
    readback = plan.get("awg_readback_inputs")
    require(isinstance(readback, dict) and set(readback) == {
                "schema", "source", "source_sha256", "projected_sha256", "policy_sources"}
            and readback["schema"] == 1
            and readback["source"] == "mobile/qualification/compact/pq_readback.go.tmpl"
            and source_map.get(readback["source"]) == readback["source_sha256"]
            and hexsha(readback["projected_sha256"])
            and isinstance(readback["policy_sources"], dict) and readback["policy_sources"],
            "Original peer shared readback projection differs")
    for path, policy in readback["policy_sources"].items():
        require(path.startswith("internal/awgpolicy/") and path.endswith(".go")
                and set(policy) == {"source_sha256", "prepared_sha256"}
                and source_map.get(path) == policy["source_sha256"] and hexsha(policy["prepared_sha256"]),
                "Original peer AWG policy source differs")
    reference = plan.get("rosenpass_reference")
    require(isinstance(reference, dict) and set(reference) == {
                "image", "revision", "platform", "version", "source_files"}
            and hexsha(reference["revision"], 40) and reference["platform"] == "linux/amd64"
            and reference["image"] == "ghcr.io/rosenpass/rosenpass:sha-" + reference["revision"][:7]
            and reference["version"] == "rosenpass 0.3.0-dev"
            and set(reference["source_files"]) == {"server/rosenpass/Dockerfile", "deploy/build-desktop-pq.py"}
            and all(source_map.get(path) == digest for path, digest in reference["source_files"].items()),
            "Original Rosenpass reference source differs")
    acquired_raw = raw["evidence/rosenpass-acquisition.json"]
    acquired = decode(acquired_raw)
    owner.validate_rosenpass_reference_record(plan, acquired)
    delivered = index.get("binaries", {}).get("rosenpass", {})
    require(result.get("rosenpass_receipt_sha256") == sha(acquired_raw)
            and delivered.get("member") == "bin/reference-rosenpass"
            and delivered.get("receipt_sha256") == sha(acquired_raw)
            and delivered.get("sha256") == acquired.get("binary_sha256")
            and index["files"]["bin/reference-rosenpass"] == {
                "bytes": acquired.get("binary_bytes"), "sha256": acquired.get("binary_sha256")},
            "Original reference Rosenpass delivery differs")
    return index, plan, source_map, tree

def cancelled(signum, frame):
    global CANCELLED
    CANCELLED = "original caller signal " + str(signum)

def owned_phase(owner, plan_path, driver, env):
    plan_raw, _ = read_file(plan_path)
    plan = decode(plan_raw)
    h = None
    try:
        argv = [sys.executable, "-B", str(driver), str(plan_path), sha(plan_raw)]
        h = owner.start(plan_path, sha(plan_raw), driver, argv, plan["master"], env)
        while h["join"] is None:
            if CANCELLED:
                owner.retire_original(h, CANCELLED)
            else:
                owner.observe(h)
            if h["join"] is None:
                time.sleep(0.2)
        owner.accepted_join(h["join"])
        require(CANCELLED is None, "Original caller cancelled")
        return h["join"]
    except BaseException:
        if h is None and owner.OWNERS:
            h = owner.OWNERS[-1]
        if h is not None and h.get("join") is None and h.get("process") is not None:
            owner.retire_original(h, "original native phase supervisor failure")
        raise

def create_master(path, purpose):
    write_json(path, {"schema": 1, "scope": purpose,
                     "inherited_owner_implementation_kind": "new-independent-peer-compilation",
                     "current_heavy_lease": None, "current_workspace_processes_started": 0,
                     "completed_original_processes": []})

def peer_input(owner, peer_output, commit, ci=None):
    peer_output = Path(peer_output)
    inventory = file_inventory(peer_output)
    require(set(inventory) == PEER_FILES | {"package-index.json", "SHA256SUMS"},
            "Original peer output is incomplete or acquired extra files")
    raw = {name: read_file(peer_output / name)[0] for name in PEER_METADATA}
    map_raw, tree_raw = (read_file(peer_output / name)[0]
                         for name in ("source-map.json", "source-tree.json"))
    index, plan, source_map, tree = peer_records(owner, raw, map_raw, tree_raw, commit, ci)
    require({name: inventory[name] for name in PEER_FILES} == index["files"],
            "Original sealed peer payload bytes differ")
    for label, member in (("awg", "bin/passive-native-peer"), ("xray", "bin/reference-xray"),
                          ("rosenpass", "bin/reference-rosenpass")):
        info = (peer_output / member).lstat()
        require(info.st_mode & 0o100 and info_record(info) == index["binaries"][label]["delivered_ci_identity"],
                "Actual original delivered peer identity changed")
    require(plan.get("source_map") == str(peer_output / "source-map.json")
            and plan.get("source_tree_record") == str(peer_output / "source-tree.json")
            and plan.get("stage") == str(peer_output / "evidence"),
            "Actual original peer evidence paths changed")
    repo, work = Path(plan["repo"]), Path(plan["work"])
    require(repo.is_absolute() and repo.resolve(strict=True) == repo
            and work.is_absolute() and work.resolve(strict=True) == work
            and tree.get("private_source_path") == str(repo), "Original private peer paths differ")
    owner.check_source(repo, source_map, tree)
    return {"raw": raw, "map_raw": map_raw, "tree_raw": tree_raw, "index": index,
            "plan": plan, "source_map": source_map, "tree": tree, "inventory": inventory}

def native_pq_tools():
    """Capture the existing native toolchain; this performs no compiler command."""
    records, contents = {}, {}
    for name, default in (("CC", "cc"), ("CXX", "c++"), ("AR", "ar")):
        requested = os.environ.get(name, default)
        require(isinstance(requested, str) and requested and not any(c.isspace() for c in requested),
                "Qualification native compiler selection is not one executable")
        resolved = shutil.which(requested)
        require(resolved is not None, "Qualification lost an existing native compiler")
        selected = Path(resolved)
        require(selected.is_absolute() and not any(c.isspace() for c in str(selected)),
                "Qualification lost the selected native compiler path")
        selected_info = selected.lstat()
        real = selected.resolve(strict=True)
        info = real.lstat()
        require(selected_info.st_uid in (0, os.geteuid())
                and stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
                and not info.st_mode & 0o022 and info.st_mode & 0o100,
                "Original native compiler ownership changed")
        if str(real) not in contents:
            raw, retained = read_file(real, uid=info.st_uid, limit=256 << 20)
            contents[str(real)] = {"sha256": sha(raw), "bytes": len(raw),
                                   "identity": info_record(retained)}
        require(info_record(real.lstat()) == contents[str(real)]["identity"]
                and info_record(selected.lstat()) == info_record(selected_info),
                "Original native compiler changed during capture")
        records[name] = {"path": str(selected), "resolved_path": str(real),
                         "selected_identity": info_record(selected_info), **contents[str(real)]}
    return records

def native_pq_environment(record):
    tools = record["tools"]
    return {"CGO_ENABLED": "1", "GOENV": "off",
            "CC": tools["CC"]["path"], "CXX": tools["CXX"]["path"], "AR": tools["AR"]["path"],
            "CGO_CFLAGS": "-O2 -g", "CGO_CPPFLAGS": "", "CGO_CXXFLAGS": "-O2 -g",
            "CGO_LDFLAGS": shlex.join(["-L" + str(Path(record["input_path"]) / "link"),
                                      *decode(record["library_json"])["native_static_libs"]])}

def verify_native_pq_record(record, repo, source_map, *, uid=None):
    """Verify sealed link metadata without executing or adopting an artifact."""
    require(isinstance(record, dict) and set(record) == {
        "schema", "purpose", "native_path", "input_path", "capture_json", "library_json",
        "native_json", "files", "tools", "runner_uid"},
        "Private native PQ admission shape differs")
    require(record["schema"] == 1 and record["purpose"] == "original-native-pq-link-admission"
            and type(record["runner_uid"]) is int and record["runner_uid"] > 0,
            "Private native PQ admission owner differs")
    builder = load_module(Path(repo) / "deploy/build-native-runtime.py",
                          source_map["deploy/build-native-runtime.py"], "routervpn_qualified_pq_input", uid=uid)
    capture, library, native = (decode(record[key]) for key in
                                ("capture_json", "library_json", "native_json"))
    policy = builder.digest()
    for key, value in builder.receipt_fields("linux/amd64", policy).items():
        require(native.get(key) == value, "Original native engine receipt differs")
    flags = library.get("native_static_libs")
    require(isinstance(flags, list) and builder.PQ.link_flags(
            "note: native-static-libs: " + " ".join(flags)) == flags,
            "Original native PQ dependency names differ")
    require(library == {**builder.PQ.receipt_fields("linux/amd64", library.get("size"),
                                                  library.get("sha256")),
                        "native_static_libs": flags},
            "Original native PQ source/target receipt differs")
    native_size, native_sha = native.get("size"), native.get("sha256")
    require(type(native_size) is int and 0 < native_size <= builder.MAX_BINARY and hexsha(native_sha),
            "Original linked native binary identity is missing")
    expected = {"schema": 1, "purpose": "native-pq-qualification-link-input",
                "target": "linux/amd64", "policy_sha256": policy,
                "native_binary": {"size": native_size, "sha256": native_sha},
                "native_receipt": {"size": len(record["native_json"].encode()),
                                   "sha256": sha(record["native_json"].encode())},
                "pq": library, "factory_sources": builder.qualification_pq_sources()}
    require(capture == expected, "Original native link capture is not exact current source")
    require(all(source_map.get(path) == value["sha256"]
                for path, value in capture["factory_sources"].items()),
            "Native PQ C ABI/header/factory source is outside the captured tree")
    files = record["files"]
    wanted = {"QUALIFICATION-PQ.json": record["capture_json"].encode(),
              "link/DESKTOP-PQ.json": record["library_json"].encode()}
    require(isinstance(files, dict) and set(files) == {*wanted, "link/libroutervpn_rosenpass.a"},
            "Private native link file inventory differs")
    for path, value in files.items():
        require(isinstance(value, dict) and set(value) == {"bytes", "sha256", "identity"}
                and type(value["bytes"]) is int and value["bytes"] > 0 and hexsha(value["sha256"])
                and value["identity"]["st_uid"] == record["runner_uid"]
                and stat.S_IMODE(value["identity"]["st_mode"]) == 0o600
                and stat.S_ISREG(value["identity"]["st_mode"])
                and value["identity"]["st_nlink"] == 1
                and value["identity"]["st_size"] == value["bytes"],
                "Original private link input ownership differs")
        if path in wanted:
            require(value["bytes"] == len(wanted[path]) and value["sha256"] == sha(wanted[path]),
                    "Original private link metadata hash differs")
        else:
            require(value["bytes"] == library["size"] and value["sha256"] == library["sha256"],
                    "Original linked static archive identity differs")
    require(set(record["tools"]) == {"CC", "CXX", "AR"}, "Original native compiler inventory differs")
    for value in record["tools"].values():
        require(set(value) == {"path", "resolved_path", "selected_identity", "sha256", "bytes", "identity"}
                and Path(value["path"]).is_absolute() and Path(value["resolved_path"]).is_absolute()
                and not any(c.isspace() for c in value["path"])
                and hexsha(value["sha256"]) and type(value["bytes"]) is int and value["bytes"] > 0
                and value["identity"]["st_uid"] in (0, record["runner_uid"])
                and stat.S_ISREG(value["identity"]["st_mode"])
                and value["identity"]["st_mode"] & 0o100
                and not value["identity"]["st_mode"] & 0o022
                and value["identity"]["st_size"] == value["bytes"],
                "Original native compiler receipt differs")
    return capture

def native_pq_input(repo, native, directory, source_map):
    native, directory = Path(native), Path(directory)
    require(native.is_absolute() and directory.is_absolute()
            and native.resolve(strict=True) == native and directory.resolve(strict=True) == directory
            and not directory.is_relative_to(native) and not native.is_relative_to(directory)
            and not any(path.is_symlink() for path in (native, directory, *directory.parents)),
            "Private native PQ input is not separate from the original bundle")
    require(directory.is_dir() and directory.stat().st_uid == os.geteuid()
            and stat.S_IMODE(directory.stat().st_mode) == 0o700,
            "Private native PQ input directory is not owned")
    builder = load_module(Path(repo) / "deploy/build-native-runtime.py",
                          source_map["deploy/build-native-runtime.py"], "routervpn_original_pq_input")
    builder.verify_qualification_pq(directory, native, builder.digest())
    records, metadata = {}, {}
    for relative, limit in (("QUALIFICATION-PQ.json", 16384), ("link/DESKTOP-PQ.json", 16384),
                            ("link/libroutervpn_rosenpass.a", builder.PQ.MAX_LIBRARY)):
        raw, info = read_file(directory / relative, limit=limit)
        records[relative] = {"bytes": len(raw), "sha256": sha(raw), "identity": info_record(info)}
        if not relative.endswith(".a"):
            metadata[relative] = raw.decode("utf-8")
    native_raw, _ = read_file(native / "NATIVE-RUNTIME.json", limit=32768)
    record = {"schema": 1, "purpose": "original-native-pq-link-admission",
              "native_path": str(native), "input_path": str(directory), "runner_uid": os.geteuid(),
              "capture_json": metadata["QUALIFICATION-PQ.json"],
              "library_json": metadata["link/DESKTOP-PQ.json"],
              "native_json": native_raw.decode("utf-8"), "files": records, "tools": native_pq_tools()}
    verify_native_pq_record(record, repo, source_map)
    return record



def pq_generated_presets(repo, source_map, *, uid=None):
    """Reuse the reviewed literal generator parser; do not run initialization."""
    path = "deploy/qualify-native-tun.py"
    generator = load_module(Path(repo) / path, source_map[path], "routervpn_pq_preset_source", uid=uid)
    source = Path(repo) / generator.AWG_INITIALIZER
    raw, _ = read_file(source, uid=uid, limit=1 << 20)
    require(sha(raw) == source_map[generator.AWG_INITIALIZER], "Original AWG initializer source differs")
    parsed = generator.generated_awg_presets(Path(repo))
    require(parsed["source"] == generator.AWG_INITIALIZER and parsed["source_sha256"] == sha(raw)
            and read_file(source, uid=uid, limit=1 << 20)[0] == raw,
            "Original AWG generator source changed while reading")
    # The existing parser has checked the single shared literal template and
    # all three exact calls. Only jc/jmax/MTU differ at the captured PQ call.
    calls = re.findall(r"(?m)^make_awg awg2-pq ([1-9][0-9]{0,9}) ([1-9][0-9]{0,9}) ([1-9][0-9]{0,9})$", raw.decode())
    require(len(calls) == 1, "Original AWG PQ preset call is not unique")
    jc, jmax, mtu = map(int, calls[0])
    parameters = dict(parsed["modes"]["awg2-strong"]["parameters"])
    require(0 < jc <= 65535 and int(parameters["jmin"]) <= jmax <= 65535 and 1280 <= mtu <= 1500,
            "Original AWG PQ preset bounds differ")
    parameters.update(jc=str(jc), jmax=str(jmax))
    return {
        "awg2-strong": {**parsed["modes"]["awg2-strong"], "source_sha256": sha(raw)},
        "awg2-pq": {"parameters": parameters, "mtu": mtu, "source_sha256": sha(raw)},
    }

def pq_admission(input_raw, tools_raw, identity, plan, namespace):
    document, tool_input = decode(input_raw), decode(tools_raw)
    require(document == plan["pq_input"] and len(input_raw) <= 4 << 20
            and tool_input == {
                "schema": 1, "source_head": plan["source_head"],
                "projection_sha256": plan["projection_sha256"],
                "work": str(Path(plan["private_root"]) / "pq-work"),
                "namespace": {"device": namespace[0], "inode": namespace[1]},
                "binaries": plan["pq_binaries"]},
            "Original PQ phase input or reference tool admission differs")
    require(stat.S_ISREG(identity["st_mode"]) and stat.S_IMODE(identity["st_mode"]) == 0o600
            and identity["st_uid"] == 0 and identity["st_nlink"] == 1
            and identity["st_size"] == len(input_raw),
            "Original PQ input file identity differs")
    return {"document": document, "sha256": sha(input_raw),
            "identity": {"device": identity["st_dev"], "inode": identity["st_ino"],
                         "bytes": identity["st_size"], "mode": identity["st_mode"], "uid": identity["st_uid"]},
            "tools_sha256": sha(tools_raw), "tools": tool_input}

def pq_topology_equal(before, after):
    # Keep complete raw rows. Re-adding only the original alias can move its
    # address/local-route serialization position; no field or row is removed.
    def normalized(value):
        value = decode(json.dumps(value))
        require(isinstance(value, dict) and isinstance(value.get("client_addresses"), list)
                and isinstance(value.get("client_routes"), list), "PQ topology shape differs")
        loopbacks = [row for row in value["client_addresses"] if row.get("ifname") == "lo"]
        require(len(loopbacks) == 1 and isinstance(loopbacks[0].get("addr_info"), list),
                "Original loopback topology is missing")
        loopbacks[0]["addr_info"].sort(key=lambda row: json.dumps(row, sort_keys=True))
        alias, remaining = [], []
        for row in value["client_routes"]:
            selected = (row.get("dev") == "lo" and row.get("type") == "local"
                        and row.get("table") == "local" and row.get("dst") in ("1.1.1.1", "1.1.1.1/32"))
            (alias if selected else remaining).append(row)
        require(len(alias) == 1, "Original payload alias local route differs")
        value["client_routes"] = remaining + alias
        return value
    return normalized(before) == normalized(after)

def runtime_children_joined(owner, original, holder, identities):
    require(owner.read_identity(os.getpid()) == original and original["pgrp"] == os.getpid()
            and holder is not None and not child_terminal(holder, owner),
            "Original runtime or peer holder changed before phase handoff")
    allowed = {os.getpid(), holder["process"].pid}
    remaining = []
    for path in Path("/proc").iterdir():
        if not path.name.isdigit() or int(path.name) in allowed:
            continue
        try:
            current = owner.read_identity(int(path.name))
            if current["pgrp"] == original["pgrp"]:
                remaining.append({"pid": int(path.name), "identity": current})
        except (FileNotFoundError, ProcessLookupError):
            pass
    users = [row for row in namespace_users(identities) if row["pid"] not in allowed]
    require(not remaining and not users, "An original test descendant remains before phase handoff")
    return {"original_runtime_pid": os.getpid(), "original_runtime_identity": original,
            "original_holder_pid": holder["process"].pid, "original_holder_identity": holder["identity"],
            "remaining_group_members": remaining, "remaining_namespace_users": users}

def native_env(owner, peer_plan, head, tree, native_pq):
    go = Path(peer_plan["go_executable"])
    require(go.is_absolute() and go.resolve(strict=True) == go
            and (Path(peer_plan["go_root"]) / "bin/go").resolve(strict=True) == go
            and owner.digest(go) == peer_plan["go_executable_sha256"],
            "Captured pinned Go executable changed")
    env = owner.ordinary_env(go)
    env.update(NATIVE_LIMITS)
    env.update(native_pq_environment(native_pq))
    env.update(peer_plan["cache_paths"])
    env.update(GOROOT=peer_plan["go_root"], ROUTERVPN_COMPACT_SOURCE_HEAD=head,
               ROUTERVPN_COMPACT_SOURCE_TREE=tree)
    return env

def compile_native(plan_path, plan_sha):
    raw, _ = read_file(plan_path)
    require(sha(raw) == plan_sha, "Native compiler plan changed")
    plan = decode(raw)
    repo, work, core, stage = (Path(plan[key]) for key in ("repo", "work", "core", "stage"))
    require(plan.get("purpose") == "native-prefix-qualification-compile"
            and repo == Path(__file__).resolve().parents[1]
            and plan.get("driver_sha256") == sha(read_file(__file__)[0])
            and plan.get("environment_limits") == NATIVE_LIMITS
            and (plan.get("compiler_budget_seconds"), plan.get("root_budget_seconds"),
                 plan.get("termination_grace_seconds")) == (900, 930, 15)
            and plan.get("cases") == list(CASES), "Fixed native compiler contract differs")
    owner = load_module(repo / OWNER_PATH, plan["owner_sha256"], "routervpn_native_compile_owner")
    peer = peer_input(owner, plan["peer_output"], plan["source_head"], plan["ci"])
    require(sha(peer["raw"]["package-index.json"]) == plan["peer_index_sha256"]
            and plan["source_tree"] == peer["tree"]["source_tree"]
            and repo == Path(peer["plan"]["repo"]) and core == Path(peer["plan"]["work"]) / "core",
            "Native compiler did not retain the original peer work/source")
    native_pq = native_pq_input(repo, plan["native_pq"]["native_path"],
                                plan["native_pq"]["input_path"], peer["source_map"])
    require(native_pq == plan["native_pq"], "Original native PQ input changed before compilation")
    require(plan.get("pq_awg") == pq_generated_presets(repo, peer["source_map"]),
            "Original generated AWG PQ/MAX presets changed before compilation")
    env = native_env(owner, peer["plan"], plan["source_head"], plan["source_tree"], native_pq)
    require(all(os.environ.get(key) == env[key] for key in
                (*NATIVE_LIMITS, *peer["plan"]["cache_paths"], "GOROOT",
                 "GOPROXY", "GOSUMDB", "PYTHONDONTWRITEBYTECODE", "GOWORK",
                 "GOOS", "GOARCH", "GOAMD64", "ROUTERVPN_COMPACT_SOURCE_HEAD",
                 "ROUTERVPN_COMPACT_SOURCE_TREE", *native_pq_environment(native_pq))),
            "Actual native compiler environment differs")
    require(not work.exists() and not work.is_symlink(), "Native compiler work already exists")
    work.mkdir(mode=0o700)
    started = time.monotonic()
    def interrupted(signum, frame):
        raise TimeoutError("Original native compilation deadline or cancellation")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    signal.setitimer(signal.ITIMER_REAL, 900)
    try:
        require(owner.metadata(["git", "-C", str(core), "rev-parse", "HEAD"], core, env).decode().strip()
                == peer["plan"]["core_pin"], "Actual reused native core pin differs")
        awg = decode(peer["raw"]["evidence/awg-compilation.json"])
        require(owner.digest(core / "go.mod") == awg["prepared_go_mod_sha256"]
                and owner.digest(core / "go.sum") == awg["prepared_go_sum_sha256"],
                "Original peer-prepared native module changed before projection")
        version = decode(owner.metadata([str(Path(peer["plan"]["go_executable"])), "env", "-json",
                                         "GOVERSION", "GOROOT", "GOOS", "GOARCH"], repo, env))
        require(version == {"GOVERSION": peer["plan"]["toolchain"], "GOROOT": peer["plan"]["go_root"],
                            "GOOS": "linux", "GOARCH": "amd64"}, "Captured native Go target differs")
        preparation = load_module(repo / PREPARER_PATH, peer["source_map"][PREPARER_PATH],
                                  "routervpn_fixed_native_prefix_preparation")
        native_link = {"admission_sha256": sha((json.dumps(native_pq, sort_keys=True, indent=2) + "\n").encode()),
                       "factory_sources": decode(native_pq["capture_json"])["factory_sources"],
                       "archive": {"sha256": decode(native_pq["library_json"])["sha256"],
                                   "bytes": decode(native_pq["library_json"])["size"]},
                       "environment": native_pq_environment(native_pq)}
        prepared = preparation.prepare(repo, core, work, native_link)
        expected_keys = {"schema", "purpose", "source_head", "source_tree", "core_pin",
                         "manifest_path", "manifest_sha256", "agent_package", "worker_package",
                         "test_binary", "worker_binary", "cases"}
        require(isinstance(prepared, dict) and set(prepared) == expected_keys
                and prepared["schema"] == 1
                and prepared["purpose"] == "native-prefix-qualification-projection"
                and prepared["source_head"] == plan["source_head"]
                and prepared["source_tree"] == plan["source_tree"]
                and prepared["core_pin"] == peer["plan"]["core_pin"]
                and prepared["agent_package"] == "./experimental/libbox/routervpn/qualificationagent"
                and prepared["worker_package"] == "./cmd/sing-box"
                and str(prepared["test_binary"]) == str(work / "native-append.test")
                and str(prepared["worker_binary"]) == str(work / "native-worker")
                and prepared["cases"] == list(CASES), "Fixed native preparation result differs")
        manifest = Path(prepared["manifest_path"])
        require(manifest.resolve(strict=True) == manifest and manifest.is_relative_to(work),
                "Projection manifest is outside the original private work")
        projection_raw, _ = read_file(manifest)
        require(sha(projection_raw) == prepared["manifest_sha256"], "Projection readback differs")
        preparation.validate_projection(decode(projection_raw), plan["source_head"], repo=repo)
        require(decode(projection_raw).get("native_pq_link") == native_link,
                "Projection does not bind the original PQ archive and compiler environment")
        require(decode(projection_raw).get("complete_case_contract") == COMPLETE_CASE_CONTRACT
                and decode(projection_raw).get("complete_ss_case_contract") == COMPLETE_SS_CASE_CONTRACT
                and decode(projection_raw).get("complete_ss_only_case_contract") == COMPLETE_SS_ONLY_CASE_CONTRACT
                and decode(projection_raw).get("complete_hy2_case_contract") == COMPLETE_HY2_CASE_CONTRACT
                and decode(projection_raw).get("complete_hy2_retained_case_contract") == COMPLETE_HY2_RETAINED_CASE_CONTRACT,
                "The fixed complete Local projection contracts differ")
        native_before = preparation.native_source_map(core)
        require(native_before == decode(projection_raw)["native_source_files"],
                "Actual projected native source differs from its original manifest")
        native_map_sha = sha((json.dumps(native_before, sort_keys=True, separators=(",", ":")) + "\n").encode())
        write_json(stage / "native-pq-input.json", native_pq)
        write_bytes(stage / "projection.json", projection_raw)
        prepared["manifest_path"] = str(manifest)
        prepared["test_binary"], prepared["worker_binary"] = str(prepared["test_binary"]), str(prepared["worker_binary"])
        write_json(stage / "preparation.json", prepared)
        common = ["-p=1", "-mod=readonly", "-trimpath", "-buildvcs=false",
                  "-tags=" + TAGS, "-ldflags=-s -w -checklinkname=0"]
        go = peer["plan"]["go_executable"]
        commands = (
            [go, "test", "-c", "-vet=off", *common, "-o", str(work / "native-append.test"),
             prepared["agent_package"]],
            [go, "build", *common, "-o", str(work / "native-worker"), prepared["worker_package"]],
        )
        command_results = []
        for argv in commands:
            remaining = 900 - (time.monotonic() - started)
            require(remaining > 0, "Original native compiler budget expired")
            result = subprocess.run(argv, cwd=core, env=env, stdin=subprocess.DEVNULL,
                                    timeout=remaining, check=False)
            command_results.append({"argv": argv, "returncode": result.returncode})
            require(result.returncode == 0, "Fixed native compiler command failed")
        require(preparation.native_source_map(core) == native_before,
                "Actual projected native source changed during compilation")
        preparation.validate_projection(decode(projection_raw), plan["source_head"], repo=repo)
        require(decode(projection_raw).get("native_pq_link") == native_link,
                "Projection does not bind the original PQ archive and compiler environment")
        require(native_pq_input(repo, native_pq["native_path"], native_pq["input_path"], peer["source_map"]) == native_pq,
                "Original native PQ archive or compiler changed during compilation")
        owner.check_source(repo, peer["source_map"], peer["tree"])
        require(file_inventory(Path(plan["peer_output"])) == peer["inventory"],
                "Sealed peer output changed during native compilation")
        binaries = {}
        for label, filename in (("test", "native-append.test"), ("worker", "native-worker")):
            binary_raw, info = read_file(work / filename, limit=256 << 20)
            require(binary_raw and info.st_mode & 0o100, "Actual compiled native executable is absent")
            binaries[label] = {"path": str(work / filename), "sha256": sha(binary_raw),
                               "bytes": len(binary_raw), "original_ci_identity": info_record(info)}
        write_json(stage / "compiler-result.json", {
            "schema": 1, "purpose": "native-prefix-qualification-compile",
            "status": "passed", "phase": "compilation", "runtime_qualified": False,
            "source_head": plan["source_head"], "source_tree": plan["source_tree"],
            "plan_sha256": plan_sha, "projection_sha256": sha(projection_raw),
            "preparation_sha256": sha(read_file(stage / "preparation.json")[0]),
            "native_source_map_sha256": native_map_sha, "native_source_unchanged": True,
            "peer_index_sha256": plan["peer_index_sha256"], "commands": command_results,
            "environment_limits": NATIVE_LIMITS, "native_pq_link": native_link,
            "elapsed_seconds": time.monotonic() - started,
            "original_root_join_required": True, "binaries": binaries,
        })
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)

def case_receipts(raw, head, projection):
    lines = raw.splitlines()
    require(len(lines) == len(CASES) and all(lines), "The fixed native case receipts are incomplete")
    rows = [decode(line) for line in lines]
    require([row.get("name") for row in rows] == list(CASES), "Native case order/identity differs")
    fields = {"schema", "name", "execution", "source_head", "projection_sha256", "rounds",
              "actual_fresh_hmac_responses", "actual_compare_private_probes",
              "actual_compare_tls_probes", "owners_joined", "namespace_ports_retired",
              "namespace_identity_unchanged"}
    counter_names = ("health", "authenticated", "tls")
    snapshot_fields = {*counter_names, "bad", "open_connections"}
    count_fields = ("actual_fresh_hmac_responses", "actual_compare_private_probes", "actual_compare_tls_probes")
    def snapshot(value):
        require(isinstance(value, dict) and set(value) == snapshot_fields
                and value["bad"] is False
                and all(type(value[key]) is int and value[key] >= 0 for key in (*counter_names, "open_connections")),
                "An original HTTP/TLS snapshot differs")
        return value
    for row in rows:
        compare = row["name"].endswith("_compare")
        require(set(row) == fields and row["schema"] == 1
                and row["source_head"] == head and row["projection_sha256"] == projection
                and row["execution"] == ("auto" if compare else "server")
                and isinstance(row["rounds"], list) and len(row["rounds"]) == 2
                and all(isinstance(round_, dict) and round_ for round_ in row["rounds"])
                and type(row["actual_fresh_hmac_responses"]) is int
                and row["actual_fresh_hmac_responses"] == 100
                and type(row["actual_compare_private_probes"]) is int
                and row["actual_compare_private_probes"] == (6 if compare else 0)
                and type(row["actual_compare_tls_probes"]) is int
                and row["actual_compare_tls_probes"] == (6 if compare else 0)
                and row["owners_joined"] is True and row["namespace_ports_retired"] is True
                and row["namespace_identity_unchanged"] is True,
                "A current native case or actual joined measurement is incomplete")
        computed = [0, 0, 0]
        for round_ in row["rounds"]:
            require(round_.get("retired_runtime_rejected") is True,
                    "The retired original runtime accepted another measurement")
            private_before, private_after = snapshot(round_.get("private_before")), snapshot(round_.get("private_after"))
            public_before, public_after = round_.get("public_before"), round_.get("public_after")
            require(isinstance(public_before, dict) and isinstance(public_after, dict)
                    and set(public_before) == set(public_after) == {"1.1.1.1", "1.0.0.1"},
                    "Original Compare public endpoint snapshots differ")
            tls = 0
            require(all(private_after[key] >= private_before[key] for key in counter_names),
                    "Original private cumulative counters regressed")
            for host in ("1.1.1.1", "1.0.0.1"):
                before, after = snapshot(public_before[host]), snapshot(public_after[host])
                require(all(after[key] >= before[key] for key in counter_names),
                        "Original public cumulative counters regressed")
                tls += after["tls"] - before["tls"]
            actual = [private_after["authenticated"] - private_before["authenticated"],
                      private_after["health"] - private_before["health"], tls]
            expected = [50, 3 if compare else 0, 3 if compare else 0]
            require(actual == expected and all(type(round_.get(key)) is int and round_[key] == value
                                               for key, value in zip(count_fields, actual)),
                    "Reported round counts do not match actual original HTTP/TLS deltas")
            computed = [left + right for left, right in zip(computed, actual)]
        require(all(row[key] == value for key, value in zip(count_fields, computed)),
                "Reported case counts do not equal its two actual joined rounds")
    totals = {"cases": len(rows), "operations": sum(len(row["rounds"]) for row in rows),
              "fresh_hmac_responses": sum(row["actual_fresh_hmac_responses"] for row in rows),
              "private_probes": sum(row["actual_compare_private_probes"] for row in rows),
              "tls_probes": sum(row["actual_compare_tls_probes"] for row in rows)}
    require(totals == {"cases": 24, "operations": 48, "fresh_hmac_responses": 2400,
                       "private_probes": 72, "tls_probes": 72}, "Actual native totals differ")
    return rows, totals

def complete_receipt(raw, head, projection, contract=COMPLETE_CASE_CONTRACT):
    """Read the separate complete owner; never promote append evidence."""
    require(isinstance(raw, bytes) and 0 < len(raw) <= 2 << 20,
            "The mandatory complete Local receipt is missing or exceeds its bound")
    value = decode(raw)
    packet_candidate = contract["modes"][-1] == "wg"
    hysteria_candidate = contract["modes"][-1] == "hysteria2"
    udp_candidate = packet_candidate or hysteria_candidate
    def fields(row, names, label):
        require(isinstance(row, dict) and set(row) == set(names.split()),
                "Complete Local " + label + " fields differ")
        return row
    def integer(value, low=0, high=None):
        return type(value) is int and value >= low and (high is None or value <= high)
    def finite(value, positive=False):
        return type(value) in (int, float) and math.isfinite(value) and (value > 0 if positive else value >= 0)
    def text(value):
        return isinstance(value, str) and 0 < len(value) <= 512 and all(ord(c) >= 32 for c in value)
    def endpoint(value, host):
        match = re.fullmatch(re.escape(host) + r":([1-9][0-9]{0,4})", value) if isinstance(value, str) else None
        require(match is not None and 1 <= int(match[1]) <= 65535,
                "Complete Local captured endpoint differs")
        return int(match[1])
    def monotonic(before, after, names, label):
        require(all(after[key] >= before[key] for key in names),
                "Complete Local " + label + " counters regressed")
    fields(value, "schema case scope source_head projection_sha256 modes source_sha256 config_sha256 "
           "launch_input_sha256 proofs physical_egress ready measurement before selected live "
           "live_download_bytes live_upload_bytes retirement closed owners_joined namespace_ports_retired "
           "namespace_identity_unchanged network_restored connected_candidate", "receipt")
    require(type(value["schema"]) is int and value["schema"] == 1
            and value["case"] == contract["case"] and value["scope"] == COMPLETE_SCOPE
            and value["source_head"] == head and value["projection_sha256"] == projection
            and value["modes"] == contract["modes"]
            and all(hexsha(value[key]) for key in ("source_sha256", "config_sha256", "launch_input_sha256"))
            and all(value[key] is True for key in
                    ("owners_joined", "namespace_ports_retired", "namespace_identity_unchanged", "network_restored")),
            "The current complete Local source or original joins are incomplete")
    ids = ["complete-node-" + str(i) for i in range(3)]
    proofs = value["proofs"]
    require(isinstance(proofs, list) and len(proofs) == 3, "Complete Local proof inventory differs")
    for i, proof in enumerate(proofs):
        fields(proof, "position profile_id node_id mode start_layer source_sha256 tag", "proof")
        require(type(proof["position"]) is int and proof["position"] == i and proof["profile_id"] == ids[i]
                and proof["mode"] == value["modes"][i] and proof["start_layer"] == "off"
                and hexsha(proof["node_id"]) and hexsha(proof["source_sha256"]) and text(proof["tag"]),
                "Complete Local proof does not match its actual paired source")
    require(all(len({proof[key] for proof in proofs}) == 3 for key in ("node_id", "source_sha256", "tag")),
            "Complete Local sources or node identities are not distinct")
    endpoint_field = "packet_endpoint" if udp_candidate else "stream_endpoint"
    candidate = fields(value["connected_candidate"], "measurement profile_id node_id source_sha256 api " + endpoint_field + " "
                       "before after path_before path_after authenticated_responses original_final_id "
                       "original_final_source_sha256 closed", "connected candidate")
    require(candidate["profile_id"] == ("complete-wg-candidate" if packet_candidate else "complete-hy2-candidate" if hysteria_candidate else "complete-ss-candidate") and hexsha(candidate["node_id"])
            and candidate["node_id"] not in {proof["node_id"] for proof in proofs}
            and hexsha(candidate["source_sha256"])
            and candidate["source_sha256"] not in {proof["source_sha256"] for proof in proofs}
            and candidate["original_final_id"] == ids[-1]
            and candidate["original_final_source_sha256"] == proofs[-1]["source_sha256"]
            and type(candidate["authenticated_responses"]) is int and candidate["authenticated_responses"] == 50
            and candidate["path_before"] == value["live"],
            "Connected candidate lost its independent source or original selected final")
    endpoint(candidate["api"], "http://10.79.0.1")
    candidate_api = candidate["api"][7:]
    candidate_port = endpoint(candidate[endpoint_field], "198.19.100.1")
    measurement = fields(value["measurement"], "request_id bytes before status after", "live measurement")
    require(hexsha(measurement["request_id"], 32) and type(measurement["bytes"]) is int
            and measurement["bytes"] == 65536, "Complete Local live request differs")
    candidate_measurement = fields(candidate["measurement"], "request_id candidate_id candidate_source_sha256 "
                                   "inventory_sha256 started_at metadata before status after service_joined "
                                   "measurement_holds native", "connected candidate measurement")
    require(hexsha(candidate_measurement["request_id"], 32)
            and candidate_measurement["request_id"] != measurement["request_id"]
            and candidate_measurement["candidate_id"] == candidate["profile_id"]
            and candidate_measurement["candidate_source_sha256"] == candidate["source_sha256"]
            and hexsha(candidate_measurement["inventory_sha256"]) and integer(candidate_measurement["started_at"], 1)
            and candidate_measurement["service_joined"] is True
            and type(candidate_measurement["measurement_holds"]) is int and candidate_measurement["measurement_holds"] == 0,
            "Connected candidate original plan, request or service join differs")
    metadata = fields(candidate_measurement["metadata"], "schema capture_sha256 prefix_position prefix_id "
                      "source_sha256 config_sha256 targets measurement" + (" candidate_mode" if udp_candidate else ""),
                      "connected candidate metadata")
    require(type(metadata["schema"]) is int and metadata["schema"] == 1 and hexsha(metadata["capture_sha256"])
            and type(metadata["prefix_position"]) is int and metadata["prefix_position"] == 1
            and metadata["prefix_id"] == ids[1] and metadata["source_sha256"] == value["source_sha256"]
            and metadata["config_sha256"] == value["config_sha256"]
            and metadata.get("candidate_mode", "") == contract["connected_candidate"]["candidate_mode"]
            and metadata["measurement"] == "routed-candidate-response"
            and isinstance(metadata["targets"], list) and len(metadata["targets"]) == 1,
            "Connected candidate metadata does not bind the actual complete proxy prefix")
    target = fields(metadata["targets"][0], "id source_sha256", "connected candidate target")
    require(target == {"id": candidate["profile_id"], "source_sha256": candidate["source_sha256"]},
            "Connected candidate public target differs from its original pair")
    readbacks = [value["ready"], measurement["before"], measurement["after"],
                 candidate_measurement["before"], candidate_measurement["after"]]
    captures, identities, tuns = [], [], []
    for readback in readbacks:
        fields(readback, "chain tun plan_ceiling", "native readback")
        chain = fields(readback["chain"], "capture progress identity", "chain observation")
        capture = fields(chain["capture"], "schema execution source_sha256 config_sha256 original_config_sha256 "
                         "launch_sha256 tls_root_sha256 target_os restored_mtu proofs dns mtu physical", "capture")
        require(type(capture["schema"]) is int and capture["schema"] == 1 and capture["execution"] == "local"
                and capture["target_os"] == "linux" and type(capture["restored_mtu"]) is int and capture["restored_mtu"] == 0
                and capture["source_sha256"] == value["source_sha256"] and capture["config_sha256"] == value["config_sha256"]
                and capture["launch_sha256"] == value["launch_input_sha256"] and capture["proofs"] == proofs
                and capture["physical"] == value["physical_egress"]
                and all(hexsha(capture[key]) for key in ("original_config_sha256", "tls_root_sha256")),
                "Complete Local immutable source, launch or fixture trust changed")
        mtu = fields(capture["mtu"], "original ceiling tun_tag prefixes", "source MTU")
        require(integer(mtu["original"], 1280) and integer(mtu["ceiling"], mtu["original"], 65535)
                and text(mtu["tun_tag"]) and isinstance(mtu["prefixes"], list) and len(mtu["prefixes"]) == 3,
                "Complete Local source MTU plan is incomplete")
        for i, bound in enumerate(mtu["prefixes"]):
            fields(bound, "position tag ceiling", "prefix MTU")
            require(type(bound["position"]) is int and bound["position"] == i and bound["tag"] == proofs[i]["tag"]
                    and integer(bound["ceiling"], mtu["original"], 65535),
                    "Actual complete TUN exceeds an original prefix ceiling")
        tun = fields(readback["tun"], "tag name index mtu", "original TUN")
        require(tun["tag"] == mtu["tun_tag"] and text(tun["name"]) and integer(tun["index"], 1)
                and type(tun["mtu"]) is int and tun["mtu"] == mtu["original"]
                and type(readback["plan_ceiling"]) is int and readback["plan_ceiling"] == mtu["ceiling"],
                "Complete Local original TUN identity or actual MTU differs")
        dns = fields(capture["dns"], "source_sha256 config_sha256 tun_tag resolver_tag resolver_sha256 final_tag", "DNS capture")
        require(dns["source_sha256"] == capture["source_sha256"] and dns["config_sha256"] == capture["config_sha256"]
                and dns["tun_tag"] == tun["tag"] and dns["final_tag"] == proofs[-1]["tag"]
                and text(dns["resolver_tag"]) and hexsha(dns["resolver_sha256"]),
                "Complete Local DNS is not bound to the original final path")
        identity = fields(chain["identity"], "engine_id session_id network_id source_sha256 config_sha256", "native identity")
        require(text(identity["engine_id"]) and text(identity["network_id"]) and hexsha(identity["session_id"])
                and identity["source_sha256"] == capture["source_sha256"]
                and identity["config_sha256"] == capture["config_sha256"],
                "Complete Local native engine/source identity differs")
        progress = fields(chain["progress"], "stage complete ready execution prefixes dns_proven public_proven", "ready progress")
        require(progress["stage"] == "selected" and progress["execution"] == "local"
                and all(progress[key] is True for key in ("complete", "ready", "dns_proven", "public_proven"))
                and isinstance(progress["prefixes"], list) and len(progress["prefixes"]) == 3,
                "The complete Local original chain is not freshly ready")
        for i, prefix in enumerate(progress["prefixes"]):
            fields(prefix, "position profile_id response_ms proven", "proved prefix")
            require(type(prefix["position"]) is int and prefix["position"] == i and prefix["profile_id"] == ids[i]
                    and prefix["proven"] is True and finite(prefix["response_ms"], True),
                    "Complete Local private prefix proof is missing")
        captures.append(capture)
        identities.append(identity)
        tuns.append(tun)
    require(all(capture == captures[0] for capture in captures)
            and all(identity == identities[0] for identity in identities)
            and all(tun == tuns[0] for tun in tuns),
            "Original complete source/native TUN changed during live or candidate measurement")
    def latency(row, samples=None):
        fields(row, "samples min_ms median_ms average_ms p90_ms max_ms jitter_ms", "live latency")
        require(integer(row["samples"], 1) and (samples is None or row["samples"] == samples)
                and all(finite(row[key], True) for key in ("min_ms", "median_ms", "average_ms", "p90_ms", "max_ms"))
                and finite(row["jitter_ms"])
                and all(row["min_ms"] <= row[key] <= row["max_ms"] for key in ("median_ms", "average_ms", "p90_ms")),
                "Complete Local live latency statistics are invalid")
    def transfer(row, idle):
        require(isinstance(row, dict), "Complete Local live transfer is missing")
        if "loaded" in row:
            fields(row, "bytes seconds mbps loaded bufferbloat_ms", "loaded transfer")
            latency(row["loaded"])
            bufferbloat = row["bufferbloat_ms"]
            require(type(bufferbloat) in (int, float) and math.isfinite(bufferbloat)
                    and abs(bufferbloat - (row["loaded"]["average_ms"] - idle["average_ms"])) <= 1e-9,
                    "Complete Local loaded-latency difference is invalid")
        else:
            fields(row, "bytes seconds mbps loaded_reason", "transfer with unavailable loaded latency")
            require(text(row["loaded_reason"]), "Complete Local loaded-latency reason is absent")
        require(type(row["bytes"]) is int and row["bytes"] == 65536
                and finite(row["seconds"], True) and finite(row["mbps"], True),
                "Complete Local transfer did not carry the actual requested bytes")
        expected = row["bytes"] * 8 / row["seconds"] / 1e6
        require(math.isfinite(expected) and abs(row["mbps"] - expected) <= expected * 1e-9,
                "Complete Local throughput differs from its actual bytes and time")
    status = fields(measurement["status"], "request_id stage complete drained results", "live service status")
    require(status["request_id"] == measurement["request_id"] and status["stage"] == "complete"
            and status["complete"] is True and status["drained"] is True
            and isinstance(status["results"], list) and len(status["results"]) == 3,
            "The original complete Local live service did not complete and drain")
    for i, result in enumerate(status["results"]):
        fields(result, "node_id role kind label ready idle download upload", "live private result")
        require(result["node_id"] == ids[i] and result["role"] == ("entry", "intermediate", "exit")[i]
                and result["kind"] == "private-node" and text(result["label"]) and result["ready"] is True,
                "Complete Local live result is not its original private prefix")
        latency(result["idle"], 6)
        transfer(result["download"], result["idle"])
        transfer(result["upload"], result["idle"])
    candidate_status = fields(candidate_measurement["status"], "request_id stage complete drained results schema measurement "
                              "prefix_position prefix_id capture_sha256 candidate_id candidate_source_sha256 measured_at expires_at",
                              "connected candidate service status")
    require(type(candidate_status["schema"]) is int and candidate_status["schema"] == 1
            and candidate_status["request_id"] == candidate_measurement["request_id"]
            and candidate_status["stage"] == "complete" and candidate_status["complete"] is True
            and candidate_status["drained"] is True and candidate_status["measurement"] == metadata["measurement"]
            and type(candidate_status["prefix_position"]) is int and candidate_status["prefix_position"] == 1
            and candidate_status["prefix_id"] == metadata["prefix_id"]
            and candidate_status["capture_sha256"] == metadata["capture_sha256"]
            and candidate_status["candidate_id"] == candidate["profile_id"]
            and candidate_status["candidate_source_sha256"] == candidate["source_sha256"]
            and integer(candidate_status["measured_at"], candidate_measurement["started_at"])
            and integer(candidate_status["expires_at"], 1)
            and candidate_status["expires_at"] - candidate_status["measured_at"] == 120000
            and isinstance(candidate_status["results"], list) and len(candidate_status["results"]) == 1,
            "Connected candidate did not complete and drain its original fresh operation")
    # Freshness was checked by the original owner at publication. An archived
    # receipt is bound to that operation; review time cannot renew or expire it.
    candidate_result = fields(candidate_status["results"][0], "node_id role kind label ready benchmark",
                              "connected candidate result")
    require(candidate_result["node_id"] == candidate["profile_id"] and candidate_result["role"] == "candidate"
            and candidate_result["kind"] == "private-agent-response" and text(candidate_result["label"])
            and candidate_result["ready"] is True, "Connected candidate scored a different or unready source")
    benchmark = fields(candidate_result["benchmark"], "schema measurement endpoint attempts failed distribution trimmed_mean_ms",
                       "connected candidate benchmark")
    require(type(benchmark["schema"]) is int and benchmark["schema"] == 1
            and benchmark["measurement"] == metadata["measurement"] and benchmark["endpoint"] == ""
            and type(benchmark["attempts"]) is int and benchmark["attempts"] == 50
            and type(benchmark["failed"]) is int and benchmark["failed"] == 0
            and finite(benchmark["trimmed_mean_ms"], True),
            "Connected candidate lacks its complete private 50-response benchmark")
    latency(benchmark["distribution"], 50)
    require(benchmark["distribution"]["min_ms"] <= benchmark["trimmed_mean_ms"] <= benchmark["distribution"]["max_ms"],
            "Connected candidate trimmed mean is outside its actual distribution")
    if udp_candidate:
        native = fields(candidate_measurement["native"], "schema owners sockets joined", "connected candidate native observation")
        owner_count = 50 if hysteria_candidate else 1
        owner_streams = 1 if hysteria_candidate else 50
        owner_kind = "hysteria2" if hysteria_candidate else "packet"
        require(type(native["schema"]) is int and native["schema"] == 1 and native["joined"] is True
                and isinstance(native["owners"], list) and len(native["owners"]) == owner_count
                and isinstance(native["sockets"], list) and len(native["sockets"]) >= owner_count,
                "Connected candidate original native owners or sockets did not join")
        for index, owner in enumerate(native["owners"], 1):
            fields(owner, "id kind role candidate_id candidate_source_sha256 options_sha256 pair_sha256 "
                   "compare_pair factory_returned closed identity_changed private_streams public_streams failed_streams",
                   "connected candidate native owner")
            require(type(owner["id"]) is int and owner["id"] == index and owner["kind"] == owner_kind
                    and owner["role"] == "connected-local" and owner["candidate_id"] == candidate["profile_id"]
                    and owner["candidate_source_sha256"] == candidate["source_sha256"] and hexsha(owner["options_sha256"])
                    and owner["pair_sha256"] == "" and owner["compare_pair"] is False
                    and owner["factory_returned"] is True and owner["closed"] is True and owner["identity_changed"] is False
                    and type(owner["private_streams"]) is int and owner["private_streams"] == owner_streams
                    and type(owner["public_streams"]) is int and owner["public_streams"] == 0
                    and type(owner["failed_streams"]) is int and owner["failed_streams"] == 0,
                    "Connected candidate native owner is not the original joined private operation")
        require(len({owner["options_sha256"] for owner in native["owners"]}) == 1,
                "Connected candidate native samples changed captured transport or TLS options")
        native_totals = {"read": 0, "write": 0}
        owner_totals = {index: {"read": 0, "write": 0} for index in range(1, owner_count + 1)}
        retained_hysteria = [proof["source_sha256"] for proof in proofs[:2] if proof["mode"] == "hysteria2"]
        for index, socket in enumerate(native["sockets"], 1):
            fields(socket, "id owner remote_schema prefix_source_sha256 prefix_config_sha256 retained_hysteria_sources "
                   "closed original_dialer_joined identity_changed successful_read_bytes successful_write_bytes "
                   "maximum_read maximum_write successful_large_reads successful_large_writes", "connected candidate native socket")
            require(type(socket["id"]) is int and socket["id"] == index and integer(socket["owner"], 1, owner_count)
                    and type(socket["remote_schema"]) is int and socket["remote_schema"] == 0
                    and socket["prefix_source_sha256"] == value["source_sha256"]
                    and socket["prefix_config_sha256"] == value["config_sha256"]
                    and socket["retained_hysteria_sources"] == retained_hysteria
                    and socket["closed"] is True and socket["original_dialer_joined"] is True
                    and socket["identity_changed"] is False,
                    "Connected candidate socket lost its actual complete source, retained prefix or original join")
            for direction in native_totals:
                total = socket["successful_" + direction + "_bytes"]
                maximum = socket["maximum_" + direction]
                large = socket["successful_large_" + direction + "s"]
                require(integer(total, 0, (1 << 64) - 1) and integer(maximum, 0, total) and integer(large)
                        and (total == 0) == (maximum == 0) and (large == 0) == (maximum <= 1197)
                        and large * 1198 <= total,
                        "Connected candidate original successful socket counters are inconsistent")
                native_totals[direction] += total
                owner_totals[socket["owner"]][direction] += total
        require(all(0 < total < (1 << 64) for total in native_totals.values())
                and all(0 < total < (1 << 64) for totals in owner_totals.values() for total in totals.values()),
                "Connected candidate original socket owners carried no fresh bytes or overflowed")
        native_private_streams = sum(owner["private_streams"] for owner in native["owners"])
    else:
        native = fields(candidate_measurement["native"], "schema owners sockets joined stream_owner streams",
                        "connected Shadowsocks native observation")
        require(type(native["schema"]) is int and native["schema"] == 1 and native["joined"] is True
                and native["owners"] == [] and native["sockets"] == []
                and isinstance(native["streams"], list) and len(native["streams"]) == 50,
                "Connected Shadowsocks original streams did not join")
        owner = fields(native["stream_owner"], "kind role candidate_id candidate_source_sha256 candidate_node_id "
                       "capture_sha256 prefix_source_sha256 prefix_config_sha256 prefix_tag retained_prefix_mode retained_prefix_source_sha256 "
                       "endpoint api cipher_method", "connected Shadowsocks native owner")
        require(owner["kind"] == "shadowsocks" and owner["role"] == "connected-local"
                and owner["candidate_id"] == candidate["profile_id"]
                and owner["candidate_source_sha256"] == candidate["source_sha256"]
                and owner["candidate_node_id"] == candidate["node_id"]
                and owner["capture_sha256"] == metadata["capture_sha256"]
                and owner["prefix_source_sha256"] == value["source_sha256"]
                and owner["prefix_config_sha256"] == value["config_sha256"]
                and owner["prefix_tag"] == proofs[1]["tag"]
                and owner["retained_prefix_mode"] == proofs[1]["mode"]
                and owner["retained_prefix_source_sha256"] == proofs[1]["source_sha256"]
                and owner["endpoint"] == candidate[endpoint_field] and owner["api"] == candidate["api"]
                and owner["cipher_method"] == "2022-blake3-aes-256-gcm",
                "Connected Shadowsocks stream owner lost its actual source, cipher or retained proxy outbound")
        for index, stream in enumerate(native["streams"], 1):
            fields(stream, "id dial_returned cipher_returned original_close_joined exchange_completed identity_changed",
                   "connected Shadowsocks original stream")
            require(type(stream["id"]) is int and stream["id"] == index
                    and all(stream[key] is True for key in
                            ("dial_returned", "cipher_returned", "original_close_joined", "exchange_completed"))
                    and stream["identity_changed"] is False,
                    "Connected Shadowsocks original dial, cipher, private exchange or close did not complete")
        native_private_streams = len(native["streams"])
    retirement = fields(value["retirement"], "service_joined measurement_holds chain_joined identity box_joined "
                        "tun_retired namespace_identity_unchanged network_restored retired_candidate_rejected", "retirement")
    require(type(retirement["measurement_holds"]) is int and retirement["measurement_holds"] == 0
            and retirement["identity"] == identities[0]
            and all(retirement[key] is True for key in ("service_joined", "chain_joined", "box_joined", "tun_retired",
                                                        "namespace_identity_unchanged", "network_restored", "retired_candidate_rejected")),
            "Original complete service, chain, Box/TUN or network retirement is incomplete")
    snapshots = [value["before"], value["selected"], value["live"], candidate["path_after"], value["closed"]]
    closed_phase = len(snapshots) - 1
    private_counters = ("health", "download_calls", "upload_calls", "download_bytes", "upload_bytes", "failed")
    public_counters = ("health", "authenticated", "tls")
    for index, snapshot in enumerate(snapshots):
        fields(snapshot, "private public dns peers", "traffic snapshot")
        require(isinstance(snapshot["private"], dict) and set(snapshot["private"]) == set(ids)
                and isinstance(snapshot["public"], dict) and set(snapshot["public"]) == {"1.1.1.1", "1.0.0.1"},
                "Complete Local original private/public endpoints differ")
        for i, profile in enumerate(ids):
            row = fields(snapshot["private"][profile], "profile_id node_id source_sha256 health download_calls "
                         "upload_calls download_bytes upload_bytes failed bad active", "private handler")
            require(row["profile_id"] == profile and row["node_id"] == proofs[i]["node_id"]
                    and row["source_sha256"] == proofs[i]["source_sha256"]
                    and all(integer(row[key]) for key in (*private_counters, "active"))
                    and row["active"] == 0 and row["bad"] is False,
                    "Complete Local private handler identity or original observation differs")
            if index:
                # Failed legitimate requests remain observable; loaded probes can
                # be cancelled by the unchanged service. They cannot replace any
                # successful scored transfer or hide unexpected traffic.
                monotonic(snapshots[index - 1]["private"][profile], row, private_counters, "private handler")
        for host, row in snapshot["public"].items():
            fields(row, "health authenticated tls bad open_connections", "public TLS handler")
            require(all(integer(row[key]) for key in (*public_counters, "open_connections"))
                    and row["bad"] is False and (index != closed_phase or row["open_connections"] == 0),
                    "Complete Local public handler failed or did not join")
            if index:
                monotonic(snapshots[index - 1]["public"][host], row, public_counters, "public handler")
        dns = fields(snapshot["dns"], "address questions responses bad failed joined", "actual DNS responder")
        endpoint(dns["address"], "10.80.0.1")
        require(integer(dns["responses"], 0, 128) and isinstance(dns["questions"], list)
                and len(dns["questions"]) == dns["responses"] and dns["bad"] is False
                and dns["failed"] is False and dns["joined"] is (index == closed_phase),
                "Complete Local DNS response or original socket join failed")
        for question in dns["questions"]:
            fields(question, "id question type class source_ip source_port answer request_sha256 response_sha256 "
                   "request_bytes response_bytes", "DNS exchange")
            require(integer(question["id"], 0, 65535) and question["question"] == "example.com."
                    and question["type"] == "A" and question["class"] == "IN"
                    and question["source_ip"] == "10.79.0.1" and integer(question["source_port"], 1, 65535)
                    and question["answer"] == "1.1.1.1" and hexsha(question["request_sha256"])
                    and hexsha(question["response_sha256"]) and question["request_sha256"] != question["response_sha256"]
                    and integer(question["request_bytes"], 12, 4096) and integer(question["response_bytes"], 12, 4096),
                    "Complete Local DNS did not use the original final peer and matching query/answer")
        if index:
            previous = snapshots[index - 1]["dns"]
            require(dns["address"] == previous["address"] and dns["responses"] >= previous["responses"]
                    and dns["questions"][:len(previous["questions"])] == previous["questions"],
                    "Original complete DNS listener or exchange history changed")
    before, selected, live, connected, closed = snapshots
    for profile in ids:
        start, ready, measured, after_candidate, retired = [snapshot["private"][profile] for snapshot in snapshots]
        require(start["health"] == 0 and ready["health"] >= 2 and measured["health"] - ready["health"] >= 7
                and all(row[key] == 0 for row in (start, ready)
                        for key in ("download_calls", "upload_calls", "download_bytes", "upload_bytes"))
                and all(row["download_calls"] == row["upload_calls"] == 1
                        and row["download_bytes"] == row["upload_bytes"] == 65536 for row in (measured, after_candidate, retired)),
                "Complete Local live traffic was not one actual download and upload through every prefix")
    for host, expected in contract["startup_tls_probes"].items():
        require(before["public"][host]["tls"] == 0
                and all(snapshot["public"][host]["tls"] == expected for snapshot in snapshots[1:]),
                "Complete Local startup public TLS proof or live separation differs")
    require(before["dns"]["responses"] == 0 and selected["dns"]["responses"] >= 1,
            "Complete Local startup did not produce a fresh actual DNS exchange")
    downloads = sum(live["private"][profile]["download_bytes"] for profile in ids)
    uploads = sum(live["private"][profile]["upload_bytes"] for profile in ids)
    require(type(value["live_download_bytes"]) is int and type(value["live_upload_bytes"]) is int
            and downloads == value["live_download_bytes"] == 196608
            and uploads == value["live_upload_bytes"] == 196608
            and sum(row["download"]["bytes"] for row in status["results"]) == downloads
            and sum(row["upload"]["bytes"] for row in status["results"]) == uploads,
            "Complete Local reported bytes differ from actual handler and live-service receipts")
    require(all(isinstance(snapshot["peers"], list) and len(snapshot["peers"]) == 3 for snapshot in snapshots),
            "Complete Local independent peer inventory differs")
    base_peers = before["peers"]
    ports = [row.get("physical_port") if isinstance(row, dict) else None for row in base_peers]
    require(all(integer(port, 1, 65535) for port in ports) and len(set(ports)) == 3 and candidate_port not in ports,
            "Complete Local physical peer listeners differ")
    physical = value["physical_egress"]
    require(physical == [{"host": "198.19.100.1", "port": ports[0], "network": "udp"}],
            "Complete Local physical entry is not its original first packet peer")
    peer_counters = ("tcp", "udp", "read_bytes", "write_bytes", "large_flows")
    flow_counters = ("read_bytes", "write_bytes", "maximum_read", "maximum_write")
    for phase, snapshot in enumerate(snapshots):
        for i, peer in enumerate(snapshot["peers"]):
            packet = value["modes"][i] == "wg"
            names = ("id mode physical_port owner_joined box_joined packet_owner flows allowed_targets" if phase == closed_phase else
                     "id mode physical_port tcp udp read_bytes write_bytes large_flows bad flows allowed_targets"
                     + (" packet rejected" if packet else ""))
            fields(peer, names, "independent peer")
            require(peer["id"] == ids[i] and peer["mode"] == value["modes"][i]
                    and type(peer["physical_port"]) is int and peer["physical_port"] == ports[i],
                    "Complete Local original independent peer identity changed")
            targets = peer["allowed_targets"]
            require(isinstance(targets, list) and all(isinstance(target, str) for target in targets)
                    and targets == sorted(set(targets)), "Complete Local peer allowlist is not the original exact set")
            api_host = "10.77.1.1" if i == 0 else "10.79.0.1"
            api = [target for target in targets if target.startswith("tcp/" + api_host + ":")]
            require(len(api) == 1, "Complete Local peer lacks its original private API target")
            endpoint(api[0][4:], api_host)
            expected_targets = {api[0]}
            if i < 2:
                expected_targets.add("udp/198.19.100.1:" + str(ports[i + 1]))
                if value["modes"][i + 1] == "shadowsocks":
                    expected_targets.add("tcp/198.19.100.1:" + str(ports[i + 1]))
            else:
                expected_targets.update(("tcp/1.1.1.1:443", "tcp/1.0.0.1:443", "udp/" + before["dns"]["address"]))
            if i == 1:
                expected_targets.add(("udp/" if udp_candidate else "tcp/") + candidate[endpoint_field])
            require(set(targets) == expected_targets and targets == base_peers[i]["allowed_targets"],
                    "Complete Local peer grants differ from the captured next/private/public/DNS tuples")
            flows = peer["flows"]
            require(isinstance(flows, list), "Complete Local original flow observations are missing")
            for flow in flows:
                fields(flow, "network target read_bytes write_bytes maximum_read maximum_write closing closed close_failed",
                       "original peer flow")
                require(flow["network"] in ("tcp", "udp") and isinstance(flow["target"], str)
                        and flow["network"] + "/" + flow["target"] in expected_targets
                        and all(integer(flow[key]) for key in flow_counters)
                        and flow["maximum_read"] <= flow["read_bytes"] and flow["maximum_write"] <= flow["write_bytes"]
                        and (flow["read_bytes"] == 0) == (flow["maximum_read"] == 0)
                        and (flow["write_bytes"] == 0) == (flow["maximum_write"] == 0)
                        and type(flow["closing"]) is bool and type(flow["closed"]) is bool
                        and (not flow["closed"] or flow["closing"]) and flow["close_failed"] is False,
                        "Complete Local original flow target/counters/close result differs")
                if phase == closed_phase:
                    require(flow["closing"] is True and flow["closed"] is True,
                            "An original complete Local peer flow did not close and join")
            if phase:
                previous = snapshots[phase - 1]["peers"][i]
                require(len(flows) >= len(previous["flows"]), "Complete Local original flow inventory shrank")
                for old, new in zip(previous["flows"], flows):
                    require(new["network"] == old["network"] and new["target"] == old["target"]
                            and (not old["closing"] or new["closing"]) and (not old["closed"] or new["closed"]),
                            "Complete Local original peer flow changed identity")
                    monotonic(old, new, flow_counters, "original peer flow")
            if phase == closed_phase:
                require(peer["owner_joined"] is True and peer["box_joined"] is True
                        and peer["packet_owner"] is packet,
                        "Complete Local independent native/packet peer did not join")
                continue
            require(peer["bad"] is False and all(integer(peer[key]) for key in peer_counters)
                    and peer["large_flows"] <= peer["tcp"] + peer["udp"],
                    "Complete Local original forwarding counters differ")
            # Aggregate counters were read before the individual flows. Traffic
            # may advance between those two passive observations.
            require(peer["tcp"] <= sum(flow["network"] == "tcp" for flow in flows)
                    and peer["udp"] <= sum(flow["network"] == "udp" for flow in flows)
                    and all(peer[key] <= sum(flow[key] for flow in flows) for key in ("read_bytes", "write_bytes")),
                    "Complete Local aggregate counters exceed the later original flow readback")
            if phase:
                previous = snapshots[phase - 1]["peers"][i]
                monotonic(previous, peer, peer_counters, "independent peer")
                if phase in (1, 2) or phase == 3 and i < 2:
                    require(peer["read_bytes"] > previous["read_bytes"] and peer["write_bytes"] > previous["write_bytes"],
                            "An original complete Local peer carried no fresh ready/live/candidate-prefix bytes")
            if packet:
                require(integer(peer["rejected"]), "Complete Local original packet rejection count is invalid")
                wire = fields(peer["packet"], "Mode Port MTU PeerPublicKey Clients", "original packet device")
                require(wire["Mode"] == "wg" and type(wire["Port"]) is int and wire["Port"] == ports[i]
                        and integer(wire["MTU"], 1280, 9000) and hexsha(wire["PeerPublicKey"])
                        and isinstance(wire["Clients"], list) and len(wire["Clients"]) == 2,
                        "Complete Local original packet device or its two clients differs")
                for client in wire["Clients"]:
                    fields(client, "PublicKey Received Sent HandshakeSeconds", "packet client counter")
                    require(hexsha(client["PublicKey"])
                            and all(integer(client[key]) for key in ("Received", "Sent", "HandshakeSeconds")),
                            "Complete Local original packet client counter is invalid")
                keys = [client["PublicKey"] for client in wire["Clients"]]
                require(keys == sorted(set(keys)) and wire["PeerPublicKey"] not in keys,
                        "Complete Local original packet keys are not distinct")
                if phase:
                    old_peer = snapshots[phase - 1]["peers"][i]
                    old_wire = old_peer["packet"]
                    require(peer["rejected"] >= old_peer["rejected"]
                            and all(wire[key] == old_wire[key] for key in ("Mode", "Port", "MTU", "PeerPublicKey"))
                            and keys == [client["PublicKey"] for client in old_wire["Clients"]],
                            "Complete Local original packet device/key identity changed")
                    for old, new in zip(old_wire["Clients"], wire["Clients"]):
                        monotonic(old, new, ("Received", "Sent", "HandshakeSeconds"), "original packet client")
                    if phase in (1, 2) or phase == 3 and i == 0:
                        require(all(sum(client[key] for client in wire["Clients"]) >
                                    sum(client[key] for client in old_wire["Clients"]) for key in ("Received", "Sent")),
                                "An original complete Local packet device carried no fresh ready/live/candidate-prefix traffic")
    candidate_snapshots = [fields(candidate[name], "private peer", "connected candidate peer snapshot")
                           for name in ("before", "after", "closed")]
    candidate_targets = ["tcp/" + candidate_api]
    require(all(candidate_targets[0] not in peer["allowed_targets"] for peer in base_peers),
            "Connected candidate API is not independent of the original three private handlers")
    candidate_wires = []
    original_keys = set()
    for i in ((0, 2) if packet_candidate else ()):
        original_keys.add(base_peers[i]["packet"]["PeerPublicKey"])
        original_keys.update(row["PublicKey"] for row in base_peers[i]["packet"]["Clients"])
    for phase, snapshot in enumerate(candidate_snapshots):
        private = fields(snapshot["private"], "health authenticated tls bad open_connections", "connected candidate private handler")
        require(all(integer(private[key]) for key in ("health", "authenticated", "tls", "open_connections"))
                and private["health"] == private["tls"] == private["open_connections"] == 0
                and private["authenticated"] == (0 if phase == 0 else 50) and private["bad"] is False,
                "Connected candidate original handler did not prove exactly 50 fresh authenticated responses and drain")
        peer = fields(snapshot["peer"],
                      "id mode physical_port owner_joined box_joined packet_owner flows allowed_targets" if phase == 2 else
                      "id mode physical_port tcp udp read_bytes write_bytes large_flows bad flows allowed_targets"
                      + (" packet rejected" if packet_candidate else ""),
                      "connected candidate independent peer")
        require(peer["id"] == candidate["profile_id"] and peer["mode"] == contract["modes"][-1]
                and type(peer["physical_port"]) is int and peer["physical_port"] == candidate_port
                and peer["allowed_targets"] == candidate_targets,
                "Connected candidate peer identity, listener or exclusive private target changed")
        flows = peer["flows"]
        require(isinstance(flows, list), "Connected candidate original flow observations are missing")
        for flow in flows:
            fields(flow, "network target read_bytes write_bytes maximum_read maximum_write closing closed close_failed",
                   "connected candidate original flow")
            require(flow["network"] == "tcp" and flow["target"] == candidate_api
                    and all(integer(flow[key], 0, (1 << 64) - 1) for key in flow_counters)
                    and flow["maximum_read"] <= flow["read_bytes"] and flow["maximum_write"] <= flow["write_bytes"]
                    and (flow["read_bytes"] == 0) == (flow["maximum_read"] == 0)
                    and (flow["write_bytes"] == 0) == (flow["maximum_write"] == 0)
                    and type(flow["closing"]) is bool and type(flow["closed"]) is bool
                    and (not flow["closed"] or flow["closing"]) and flow["close_failed"] is False,
                    "Connected candidate original flow used a different endpoint or retained a close error")
            if phase == 2:
                require(flow["closing"] is True and flow["closed"] is True,
                        "Connected candidate original forwarded flow did not close and join")
        if phase:
            previous = candidate_snapshots[phase - 1]["peer"]
            require(len(flows) >= len(previous["flows"]), "Connected candidate original flow inventory shrank")
            for old, new in zip(previous["flows"], flows):
                require(new["network"] == old["network"] and new["target"] == old["target"]
                        and (not old["closing"] or new["closing"]) and (not old["closed"] or new["closed"]),
                        "Connected candidate original flow identity changed")
                monotonic(old, new, flow_counters, "connected candidate original flow")
        if phase == 2:
            require(peer["owner_joined"] is True and peer["box_joined"] is True and peer["packet_owner"] is packet_candidate,
                    "Connected candidate independent native/packet peer did not join")
            continue
        require(peer["bad"] is False
                and (not packet_candidate or type(peer["rejected"]) is int and peer["rejected"] == 0)
                and all(integer(peer[key]) for key in peer_counters) and peer["udp"] == 0
                and peer["large_flows"] <= peer["tcp"]
                and peer["tcp"] <= len(flows)
                and all(peer[key] <= sum(flow[key] for flow in flows) for key in ("read_bytes", "write_bytes")),
                "Connected candidate original forwarding counters differ")
        if phase == 0:
            require(not flows and all(peer[key] == 0 for key in peer_counters),
                    "Connected candidate peer carried traffic before its original candidate operation")
        else:
            monotonic(candidate_snapshots[0]["peer"], peer, peer_counters, "connected candidate peer")
            require(peer["tcp"] > 0 and peer["read_bytes"] > 0 and peer["write_bytes"] > 0,
                    "Connected candidate independent peer carried no measured private bytes")
        if packet_candidate:
            wire = fields(peer["packet"], "Mode Port MTU PeerPublicKey Clients", "connected candidate original packet device")
            require(wire["Mode"] == "wg" and type(wire["Port"]) is int and wire["Port"] == candidate_port
                    and type(wire["MTU"]) is int and wire["MTU"] == base_peers[2]["packet"]["MTU"] == 1800
                    and hexsha(wire["PeerPublicKey"]) and isinstance(wire["Clients"], list) and len(wire["Clients"]) == 2,
                    "Connected candidate original packet device differs")
            for client in wire["Clients"]:
                fields(client, "PublicKey Received Sent HandshakeSeconds", "connected candidate packet client")
                require(hexsha(client["PublicKey"])
                        and all(integer(client[key], 0, (1 << 64) - 1) for key in ("Received", "Sent"))
                        and integer(client["HandshakeSeconds"], 0, (1 << 63) - 1),
                        "Connected candidate original packet client counter is invalid")
            keys = [client["PublicKey"] for client in wire["Clients"]]
            require(keys == sorted(set(keys)) and wire["PeerPublicKey"] not in keys
                    and not ({wire["PeerPublicKey"], *keys} & original_keys),
                    "Connected candidate packet keys are not independent of the original complete path")
            if phase == 0:
                require(all(client[key] == 0 for client in wire["Clients"] for key in ("Received", "Sent", "HandshakeSeconds")),
                        "Connected candidate packet device was already used")
            else:
                old_wire = candidate_wires[0]
                require(all(wire[key] == old_wire[key] for key in ("Mode", "Port", "MTU", "PeerPublicKey"))
                        and keys == [client["PublicKey"] for client in old_wire["Clients"]],
                        "Connected candidate original device/key identity changed")
                active = [client for client in wire["Clients"] if any(client[key] != 0 for key in ("Received", "Sent", "HandshakeSeconds"))]
                require(len(active) == 1 and all(active[0][key] > 0 for key in ("Received", "Sent", "HandshakeSeconds")),
                        "Connected candidate did not use exactly one original fresh WG client")
            candidate_wires.append(wire)
    require(candidate_snapshots[2]["private"] == candidate_snapshots[1]["private"]
            and candidate_snapshots[1]["private"]["authenticated"] - candidate_snapshots[0]["private"]["authenticated"]
                == candidate["authenticated_responses"] == native_private_streams == benchmark["attempts"],
            "Connected candidate reported response count differs from its original handler/native/service receipts")
    for snapshot, expected in ((live, False), (connected, True)):
        carried = [flow for flow in snapshot["peers"][1]["flows"]
                   if flow["network"] == ("udp" if udp_candidate else "tcp")
                   and flow["target"] == candidate[endpoint_field]]
        totals = [sum(flow[key] for flow in carried) for key in ("read_bytes", "write_bytes")]
        require(all(total > 0 for total in totals) if expected else all(total == 0 for total in totals),
                "Connected candidate traffic did not newly traverse the original retained proxy outbound")
    return {
        "case": value["case"], "scope": COMPLETE_SCOPE, "receipt_sha256": sha(raw),
        "source_sha256": value["source_sha256"], "config_sha256": value["config_sha256"],
        "launch_input_sha256": value["launch_input_sha256"], "request_id": measurement["request_id"],
        "live_prefixes": 3, "live_download_bytes": downloads, "live_upload_bytes": uploads,
        "startup_tls_probes": contract["startup_tls_probes"],
        "dns_responses": closed["dns"]["responses"], "tun": tuns[0], "owners_joined": True,
        "connected_candidate": {
            "request_id": candidate_measurement["request_id"], "profile_id": candidate["profile_id"],
            "source_sha256": candidate["source_sha256"], "capture_sha256": metadata["capture_sha256"],
            "inventory_sha256": candidate_measurement["inventory_sha256"], "prefix_position": 1,
            "candidate_mode": contract["connected_candidate"]["candidate_mode"],
            "authenticated_responses": candidate["authenticated_responses"], "service_joined": True, "owners_joined": True,
        },
    }

NFT_SCRIPT = """add table ip rv_selected
add set ip rv_selected tcp_ports { type inet_service; }
add set ip rv_selected udp_ports { type inet_service; }
add chain ip rv_selected before { type nat hook prerouting priority dstnat; policy accept; }
add rule ip rv_selected before iifname "rv-peer" ip daddr 198.19.100.1 tcp dport @tcp_ports counter dnat to 198.19.101.1
add rule ip rv_selected before iifname "rv-peer" ip daddr 198.19.100.1 udp dport @udp_ports counter dnat to 198.19.101.1
add chain ip rv_selected after { type nat hook postrouting priority srcnat; policy accept; }
add rule ip rv_selected after oifname "rv-peer" ip daddr 198.19.101.1 tcp dport @tcp_ports counter snat to 198.18.10.2
add rule ip rv_selected after oifname "rv-peer" ip daddr 198.19.101.1 udp dport @udp_ports counter snat to 198.18.10.2
add chain ip rv_selected routed { type filter hook forward priority filter; policy drop; }
add rule ip rv_selected routed iifname "rv-peer" oifname "rv-peer" ct state established,related counter accept
add rule ip rv_selected routed iifname "rv-peer" oifname "rv-peer" ip daddr 198.19.101.1 tcp dport @tcp_ports counter accept
add rule ip rv_selected routed iifname "rv-peer" oifname "rv-peer" ip daddr 198.19.101.1 udp dport @udp_ports counter accept
"""
LOOPBACK_ADDRESSES = ("198.19.101.1", "10.77.1.1", "10.77.1.2", "10.79.0.1",
                      "10.80.0.1", "1.1.1.1", "1.0.0.1")
RETURN_ADDRESSES = ("198.19.101.1", "10.77.1.1", "10.77.1.2", "10.79.0.1")

def pq_phase_receipt(raw, head, projection, inputs):
    """Accept the exact-source six-row consumer and its original retirement ledger."""
    require(type(raw) is bytes and 0 < len(raw) <= 16 << 20, "PQ phase receipt is missing or unbounded")
    value = decode(raw)
    modes = ["wg-pq", "awg2-pq", "max-quic-wg", "max-quic-awg", "max-tls-wg", "max-tls-awg"]
    def number(n):
        require(type(n) is int and 0 <= n < 1 << 64, "PQ phase integer differs")
        return n
    def flags(row, names):
        require(isinstance(row, dict) and all(row.get(name) is True for name in names.split()),
                "PQ original work or retirement is unproved")
    def progress(before, after, names, strict=False):
        require(all(number(after[name]) > number(before[name]) if strict else
                    number(after[name]) >= number(before[name]) for name in names.split()),
                "PQ original observations or counters did not advance")
    flags(value, "measurements_passed all_original_phase_owners_joined original_inputs_unchanged tools_retirement_attempted")
    document, tools_input = inputs["document"], inputs["tools"]
    require(value["schema"] == 1 and value["purpose"] == "native-pq-six-row-qualification"
            and value["status"] == "passed" and "failure" not in value and value["modes"] == modes
            and value["source_head"] == document["source_head"] == tools_input["source_head"] == head
            and value["projection_sha256"] == document["projection_sha256"] == tools_input["projection_sha256"] == projection
            and value["input_sha256"] == inputs["sha256"] and value["input_identity"] == inputs["identity"]
            and value["tools_input_sha256"] == inputs["tools_sha256"]
            and value["original_owners_retained_for_outer_join"] is False, "PQ original input/source binding differs")
    require((value["root_budget_seconds"], value["setup_budget_seconds"], value["row_work_seconds"],
             value["row_unwind_seconds"], value["final_retirement_reserve_seconds"]) == (3600, 60, 540, 30, 120),
            "PQ phase deadlines changed")
    ns = 1_000_000_000
    start, end, setup, rows_end, closing, finish = [number(value[name]) for name in
        ("started_at_unix_nano", "phase_deadline_unix_nano", "setup_finished_at_unix_nano",
         "rows_finished_at_unix_nano", "cleanup_started_at_unix_nano", "finished_at_unix_nano")]
    require(start > 0 and end - start == 3600 * ns and start <= setup <= start + 60 * ns
            and setup <= rows_end <= end - 120 * ns and rows_end <= closing <= finish <= end
            and finish - closing <= 120 * ns, "PQ phase crossed its original work/retirement bound")
    tools = value["tools_retirement"]
    flags(tools, "original_namespace_fd_closed private_files_removed")
    require(tools["schema"] == 1 and tools["source_head"] == head and tools["projection_sha256"] == projection
            and tools["binaries"] == tools_input["binaries"] and tools["namespace"] == tools_input["namespace"],
            "PQ original tools source or namespace changed")
    children, claimed, groups = {}, set(), set()
    def joined(row, label=None, register=False):
        flags(row, "original_wait_joined pidfd_terminal pidfd_closed namespace_inherited_from_captured_current original_input_closed")
        require(row["schema"] == 1 and row["exit_code"] == 0 and row["forced_retirement"] is False
                and row["label"] in tools["binaries"] and (label is None or row["label"] == label)
                and row["binary_sha256"] == tools["binaries"][row["label"]]["sha256"]
                and row["namespace"] == tools["namespace"], "PQ original reference process did not retire normally")
        began, stopped = number(row["started_at_unix_nano"]), number(row["retired_at_unix_nano"])
        require(start <= began <= stopped <= finish and number(row["pid"]) > 0
                and number(row["process_group"]) > 0, "PQ child lifetime differs")
        groups.add(row["process_group"])
        require(set(row["streams"]) == {"stdout", "stderr"}, "PQ original pipe ledger differs")
        for stream in row["streams"].values():
            flags(stream, "eof original_pipe_closed")
            require(hexsha(stream["sha256"]) and number(stream["bytes"]) >= 0, "PQ original pipe receipt differs")
        key = (row["pid"], began)
        if register:
            require(key not in children, "PQ original child repeated")
            children[key] = row
        else:
            require(children.get(key) == row, "PQ row claims an unretained or changed child")
            claimed.add(key)
        return row
    require(isinstance(tools["original_children"], list) and tools["original_children"], "PQ original child ledger missing")
    for child in tools["original_children"]:
        joined(child, register=True)
    require(len(groups) == 1, "PQ references changed their inherited original process group")
    rows, admissions = value["rows"], value["row_admissions"]
    require(len(rows) == len(admissions) == 6 and [row["mode"] for row in rows] == modes,
            "PQ original six-row matrix differs")
    nonces, positives, denials, prior = set(), 0, 0, setup
    for mode, row, admission in zip(modes, rows, admissions):
        composite, awg, xhttp = mode.startswith("max-"), mode.endswith("awg") or mode == "awg2-pq", mode.startswith("max-tls-")
        controls = ["outer", "ss", "base"] if composite else ["base"]
        base_mode = "awg2-pq" if awg else "wg-pq"
        flags(row, "measurements_passed all_original_row_owners_joined network_restored original_namespace_unchanged")
        require(row["schema"] == 1 and row["case"] == "complete-" + mode and row["status"] == "passed"
                and "failure" not in row and "failure_snapshot" not in row
                and (row["work_budget_seconds"], row["unwind_budget_seconds"]) == (540, 30), "PQ row identity differs")
        admitted, began, measured, stopped = [number(item) for item in
            (admission["admitted_at_unix_nano"], row["started_at_unix_nano"],
             row["measurement_finished_at_unix_nano"], row["finished_at_unix_nano"])]
        require(admission["mode"] == mode and prior <= admitted <= began <= measured <= stopped <= rows_end
                and measured - began <= 540 * ns and stopped - began <= 570 * ns
                and 570 * ns <= number(admission["remaining_before_final_retirement_ns"]) <= end - 120 * ns - admitted,
                "PQ row escaped its original admission/work/unwind bound")
        prior = stopped
        source, initial = row["source"], row["initial_server"]
        require(source["mode"] == mode and all(hexsha(source[name]) for name in
                ("source_sha256", "config_sha256", "launch_sha256", "pairing_sha256", "node_id", "pq_client_identity")),
                "PQ canonical compiled source capture is missing")
        mtu, parameters = 1280, None
        if awg:
            generated = row["generated_awg"]
            preset_name = "awg2-strong" if composite else "awg2-pq"
            preset = document["awg"][preset_name]
            require(generated["mode"] == preset_name and
                    all(generated[name] == preset[name] for name in ("mtu", "parameters", "source_sha256")),
                    "PQ actual AWG preset differs from original admission")
            mtu, parameters = preset["mtu"], generated["parameters_sha256"]
            require(parameters == sha("".join(k + "=" + preset["parameters"][k] + "\n"
                                              for k in sorted(preset["parameters"])).encode()), "PQ actual AWG UAPI policy differs")
        origin = row["first_key"]["before"]
        client_origin, server_origin = origin["client"]["pq"]["base"], origin["server"]
        client_owner, server_owner = client_origin["owner"], server_origin["owner"]
        require(hexsha(client_owner) and hexsha(server_owner) and client_owner != server_owner
                and initial["owner"] == server_owner and initial["psk_sha256"] != server_origin["psk_sha256"]
                and initial["peer_public_key"] == server_origin["peer_public_key"]
                and initial["immutable_device_sha256"] == server_origin["immutable_device_sha256"],
                "PQ independent packet-owner capture differs")
        base_identity = "owner base_mode tag peer_public_key mtu immutable_device_sha256 peer_endpoint endpoint_binding".split()
        wrapper_origin = origin["client"]["pq"]
        keygen = row["original_key_generation"]
        require(keygen["generator"] == "original-reference-rosenpass"
                and keygen["binary_sha256"] == tools["binaries"]["rosenpass"]["sha256"]
                and wrapper_origin["rp_public_sha256"] == keygen["client_public_sha256"]
                and wrapper_origin["rp_peer_sha256"] == keygen["server_public_sha256"]
                and len(keygen["original_generator_joins"]) == 2, "PQ independent key generation binding differs")
        for child in keygen["original_generator_joins"]:
            joined(child, "rosenpass")
            require(began <= child["started_at_unix_nano"] <= child["retired_at_unix_nano"] <= measured,
                    "PQ key generation escaped its original row")
        def bases(observation):
            native, server = observation["client"], observation["server"]
            flags(native, "original_native_unchanged")
            require(native["mode"] == mode and native["profile_id"] == row["case"]
                    and all(native[name] == source[name] for name in
                            ("source_sha256", "config_sha256", "launch_sha256", "pairing_sha256",
                             "node_id", "pq_client_identity", "physical_egress"))
                    and all(native[name] == origin["client"][name] for name in ("tun_name", "tun_index", "tun_mtu")),
                    "PQ original Box/source/TUN changed")
            wrapper = native["pq"]
            flags(wrapper, "original_identity_unchanged wrapper_retained controller_started controller_ready "
                          "native_protocol_open protected_connection_retained")
            require(all(wrapper[name] == wrapper_origin[name] for name in
                        ("owner", "packet_peer_public_key", "rp_public_sha256", "rp_peer_sha256", "rp_endpoint",
                         "rp_version", "endpoint_type", "tag", "base_mode")), "PQ original controller capture changed")
            client = wrapper["base"]
            for actual, original, tag in ((client, client_origin, "proxy"), (server, server_origin, "pq-peer")):
                require(all(actual[name] == original[name] for name in base_identity) and actual["tag"] == tag
                        and actual["base_mode"] == base_mode and actual["mtu"] == mtu
                        and actual.get("parameters_sha256") == parameters and hexsha(actual["psk_sha256"]),
                        "PQ actual packet identity changed")
                adopted, applied, observed = [number(actual[name]) for name in
                    ("key_adopted_at_unix_nano", "last_apply_at_unix_nano", "observed_at_unix_nano")]
                handshake = number(actual["last_handshake_time_sec"]) * ns + number(actual["last_handshake_time_nsec"])
                require(began <= adopted <= applied <= observed <= stopped
                        and actual["last_handshake_time_nsec"] < ns and adopted < handshake <= observed
                        and 1 <= number(actual["key_epoch"]) <= 8
                        and actual["key_epoch"] <= number(actual["apply_sequence"]) <= 4096,
                        "PQ actual post-adoption handshake or epoch is missing")
            require(client["psk_sha256"] == server["psk_sha256"] != initial["psk_sha256"]
                    and client["peer_public_key"] != server["peer_public_key"]
                    and client["endpoint_binding"] == "captured" and server["endpoint_binding"] == "learned"
                    and client["peer_endpoint"] and server["peer_endpoint"], "PQ original peers did not adopt the same real key")
            return client, server
        def same(before, after):
            for old, new in zip(before, after):
                progress(old, new, "key_epoch apply_sequence key_adopted_at_unix_nano last_apply_at_unix_nano "
                                  "observed_at_unix_nano received_bytes sent_bytes")
        guard_identity = "table table_handle owner source_sha256 immutable_rules_sha256".split()
        def guard(actual, blocked=""):
            require(all(actual[name] == origin["guard"][name] for name in guard_identity)
                    and actual["blocked"] == blocked and
                    actual["counters"]["physical-deny"] == {"packets": 0, "bytes": 0},
                    "PQ original layer guard changed or admitted a physical bypass")
        cleanup = row["cleanup"]
        owners = ["original-complete-client", "original-layer-guard"]
        owners += ["original-xray-outer", "original-cover"] if xhttp else ["original-hy2-outer"] if composite else []
        owners += ["original-ss-middle"] if composite else []
        owners += ["original-rosenpass-peer", "original-packet-peer"] + ([] if awg else ["base-router"])
        owners += ["private-api", "literal-dns-boundary", "tls-target", "rosenpass-keys", "physical-ports"]
        require([item["owner"] for item in cleanup] == owners, "PQ users-before-keys retirement order changed")
        retired = {}
        for item in cleanup:
            require(set(item) == ({"owner", "original_close_returned"} if item["owner"] == "rosenpass-keys" else
                                 {"owner", "original_close_returned", "retirement"})
                    and item["original_close_returned"] is True, "PQ original row owner did not close")
            if "retirement" in item:
                retired[item["owner"]] = item["retirement"]
        rp = retired["original-rosenpass-peer"]
        flags(rp, "key_reads_joined")
        rp_join = joined(rp["original_reference_join"], "rosenpass")
        events = row["original_key_events"]
        require(2 <= len(events) <= 64 and [event["sequence"] for event in events] == list(range(1, len(events) + 1))
                and rp["key_events"] == [event["original_output"] for event in events], "PQ original key-event ledger changed")
        for event in events:
            output, adoption = event["original_output"], event["actual_server_adoption"]
            require(output["event"] == "exchanged" and output["sequence"] == event["sequence"]
                    and output["psk_sha256"] == adoption["psk_sha256"] == event["psk_sha256"]
                    and output["observed_at_unix_nano"] == event["output_observed_at_unix_nano"]
                    and output["original_process_id"] == rp_join["pid"]
                    and output["original_reference_sha256"] == rp_join["binary_sha256"]
                    and output["config_sha256"] == rp["config_sha256"]
                    and adoption["owner"] == server_owner
                    and number(adoption["last_apply_at_unix_nano"]) >= number(event["output_observed_at_unix_nano"]),
                    "PQ actual server adoption is not bound to its original independent key output")
        def probe(actual, accepted, before, after):
            nonlocal positives, denials
            route, native = actual["route"], origin["client"]
            nonce = actual["nonce"]
            require(hexsha(nonce, 32) and nonce not in nonces and hexsha(actual["payload_sha256"])
                    and actual["logical_target"] == "1.1.1.1:443" and actual["expected_success"] is accepted
                    and actual["forward_target"] == row["first_key"]["probe"]["forward_target"]
                    and actual["trust_sha256"] == row["first_key"]["probe"]["trust_sha256"]
                    and route["destination"] == "1.1.1.1" and route["device"] == native["tun_name"]
                    and route["tun_index"] == native["tun_index"] and route["original_command_exit"] == 0
                    and route["original_namespace_unchanged"] is True, "PQ fresh literal TUN/TLS proof changed")
            nonces.add(nonce)
            began_probe, ended_probe = number(actual["started_at_unix_nano"]), number(actual["finished_at_unix_nano"])
            require(began <= began_probe < ended_probe <= measured
                    and max(item["observed_at_unix_nano"] for item in before) <= began_probe
                    and min(item["observed_at_unix_nano"] for item in after) >= ended_probe
                    and actual["original_connection_closed"] is actual["original_connection_acquired"],
                    "PQ original connection or surrounding native snapshots did not join")
            if accepted:
                require(actual["original_connection_acquired"] is True and
                        (actual["uploaded_bytes"], actual["downloaded_bytes"], actual["tls_version"]) == (32768, 32768, 0x0304)
                        and actual["tls_resumed"] is False and actual["server_received_original_request"] is True,
                        "PQ original fresh TLS payload was not proved")
                positives += 1
            else:
                require(actual["refused"] is True and actual["refusal"] == "original-application-deadline"
                        and actual["server_received_original_request"] is False, "PQ layer loss did not deny actual application traffic")
                denials += 1
        def positive(record):
            before, after = bases(record["before"]), bases(record["after"])
            same(before, after)
            for old, new in zip(before, after):
                require(all(new[name] == old[name] for name in ("psk_sha256", "key_epoch", "key_adopted_at_unix_nano")),
                        "PQ fresh payload crossed an unbound key epoch")
                progress(old, new, "received_bytes sent_bytes", True)
            guard(record["before"]["guard"]); guard(record["after"]["guard"])
            for direction in ("rx", "tx"):
                require(number(record["after"]["client"]["tun_bytes"][direction]) -
                        number(record["before"]["client"]["tun_bytes"][direction]) >= 32768,
                        "PQ original kernel TUN did not carry fresh payload")
            for role in controls:
                progress(record["before"]["guard"]["counters"]["tuple-" + role],
                         record["after"]["guard"]["counters"]["tuple-" + role], "packets bytes", True)
            output = record["original_key_output"]
            require(output in events and output["psk_sha256"] == after[0]["psk_sha256"],
                    "PQ accepted key has no original output and actual adoption")
            probe(record["probe"], True, before, after)
            return before, after
        first_before, first_after = positive(row["first_key"])
        previous = first_after
        require([loss["role"] for loss in row["layer_loss"]] == controls, "PQ distinct mandatory layer-loss matrix differs")
        for loss in row["layer_loss"]:
            before, after = bases(loss["before"]), bases(loss["after"])
            same(previous, before); same(before, after)
            require(all(old["psk_sha256"] == new["psk_sha256"] for old, new in zip(before, after)),
                    "PQ layer loss replaced its original key")
            role = loss["role"]
            guard(loss["before"]["guard"]); guard(loss["blocked"], role); guard(loss["after"]["guard"], role)
            require(number(loss["blocked"]["block_handle"]) > 0
                    and loss["blocked"]["block_handle"] == loss["after"]["guard"]["block_handle"],
                    "PQ negative probe changed its original layer drop")
            progress(loss["blocked"]["counters"]["deny-" + role],
                     loss["after"]["guard"]["counters"]["deny-" + role], "packets bytes", True)
            probe(loss["probe"], False, before, after)
            restored, previous = positive(loss["restoration"])
            same(after, restored)
        second_before, second_after = positive(row["second_key"])
        same(previous, second_before)
        for old, new in zip(first_after, second_before):
            require(new["psk_sha256"] != old["psk_sha256"], "PQ second key is not distinct")
            progress(old, new, "key_epoch apply_sequence key_adopted_at_unix_nano", True)
        native = retired["original-complete-client"]
        flags(native, "original_native_joined original_tun_removed namespace_identity_unchanged network_restored")
        require(native["mode"] == mode and native["source_sha256"] == source["source_sha256"]
                and native["config_sha256"] == source["config_sha256"], "PQ original native retirement source differs")
        wrapper, base = native["pq"], native["pq"]["base"]
        flags(wrapper, "original_identity_unchanged wrapper_retained controller_joined native_protocol_joined "
                       "protected_connection_closed peer_owner_closed")
        require(wrapper["owner"] == base["owner"] == client_owner and wrapper["observation_failed"] is False,
                "PQ original client controller retirement differs")
        flags(base, "device_wait_closed endpoint_closed original_identity_unchanged stack_closed")
        require(base["base_mode"] == base_mode and base["observation_failed"] is False
                and (not awg or base["bind_closed"] is True), "PQ actual base retirement differs")
        packet = retired["original-packet-peer"]
        require(packet["owner"] == server_owner and packet["observation_failed"] is False, "PQ original packet owner retirement differs")
        if awg:
            external = packet["original_external_peer"]
            flags(external, "original_device_unchanged original_input_joined original_device_joined "
                            "original_raw_adapter_joined original_target_flows_joined")
            require(external["kind"] == "closed" and external["owner_id"] == server_owner and external["failed"] is False
                    and external["base"]["psk_sha256"] == second_after[1]["psk_sha256"], "PQ original AWG terminal record differs")
            joined(packet["original_process_join"], "awg")
        else:
            flags(packet, "device_wait_closed endpoint_closed original_identity_unchanged stack_closed")
        flags(retired["original-layer-guard"], "original_table_removed original_namespace_unchanged")
        require(all(retired["original-layer-guard"][name] == origin["guard"][name] for name in guard_identity),
                "PQ retired layer table is not the original")
        for owner in ("base-router", "original-ss-middle", "original-hy2-outer"):
            if owner in retired:
                flags(retired[owner], "original_box_joined original_flows_joined")
        if xhttp:
            require(len(row["original_xray"]["key_commands"]) == 3, "PQ actual Xray key generators missing")
            for child in row["original_xray"]["key_commands"]:
                joined(child, "xray")
            joined(retired["original-xray-outer"], "xray"); joined(retired["original-cover"], "awg")
        flags(retired["literal-dns-boundary"], "original_socket_joined")
        require(retired["literal-dns-boundary"]["requests"] == 0, "PQ literal proof used DNS")
        target = retired["tls-target"]
        flags(target, "original_server_joined original_connections_joined")
        require(target["requests"] == 2 + 2 * len(controls) and target["http"]["tls"] == 2 + len(controls),
                "PQ original TLS request ledger differs")
        for http in (target["http"], retired["private-api"]):
            require(http["bad"] is False and http["open_connections"] == 0, "PQ original HTTP connections did not retire")
        flags(retired["physical-ports"], "original_elements_removed")
    require(claimed == set(children) and (positives, denials) == (26, 14), "PQ original children or complete traffic matrix differs")
    return {"status": "passed", "source_head": head, "projection_sha256": projection, "phase_sha256": sha(raw),
            "input_sha256": inputs["sha256"], "tools_input_sha256": inputs["tools_sha256"],
            "case_count": 6, "case_ids": ["complete-" + mode for mode in modes],
            "distinct_key_epochs": 12, "fresh_tls_exchanges": positives, "layer_loss_denials": denials,
            "payload_bytes_per_success": 32768, "all_original_phase_owners_joined": True,
            "original_namespace_fd_closed": True, "private_files_removed": True}

def namespace_identity(path):
    info = os.stat(path)
    return [info.st_dev, info.st_ino]

def spawn_original(argv, owner, *, log=None, stdin=None, stdout=None, env=None, pass_fds=()):
    child = {"process": None, "pidfd": None, "identity": None, "join": None, "log": log,
             "argv": list(argv), "term_sent": False, "kill_sent": False}
    child["process"] = subprocess.Popen(argv, stdin=stdin, stdout=log if log is not None else stdout,
                                        stderr=subprocess.STDOUT if log is not None else subprocess.PIPE,
                                        env=env, pass_fds=pass_fds)
    try:
        child["pidfd"] = os.pidfd_open(child["process"].pid)
        child["identity"] = owner.read_identity(child["process"].pid)
        return child
    except BaseException:
        # A failed admission is never accepted, but the actual new child must
        # still be retired and joined through its retained Popen object.
        child["process"].terminate()
        try:
            child["process"].wait(timeout=5)
        except subprocess.TimeoutExpired:
            child["process"].kill()
            child["process"].wait(timeout=5)
        for pipe in (child["process"].stdin, child["process"].stdout, child["process"].stderr):
            if pipe is not None and not pipe.closed:
                pipe.close()
        if child["pidfd"] is not None:
            os.close(child["pidfd"])
        if log is not None:
            log.close()
        raise

def child_terminal(child, owner):
    process = child["process"]
    require(process.returncode is None and child["pidfd"] is not None
            and owner.read_identity(process.pid) == child["identity"],
            "Original child is no longer retained")
    return bool(select.select([child["pidfd"]], [], [], 0)[0])

def join_child(child, owner, *, seconds=5, retire=False):
    if child["join"] is not None:
        return child["join"]
    if not child_terminal(child, owner) and not select.select([child["pidfd"]], [], [], seconds)[0]:
        require(retire, "Original child did not finish within its existing wait")
        signal.pidfd_send_signal(child["pidfd"], signal.SIGTERM)
        child["term_sent"] = True
        if not select.select([child["pidfd"]], [], [], 5)[0]:
            signal.pidfd_send_signal(child["pidfd"], signal.SIGKILL)
            child["kill_sent"] = True
            require(select.select([child["pidfd"]], [], [], 5)[0], "Original child remains nonterminal")
    require(child_terminal(child, owner), "Original child pidfd is not terminal")
    process = child["process"]
    code = process.wait(timeout=0)
    if child["log"] is not None:
        child["log"].close()
    for pipe in (process.stdin, process.stdout, process.stderr):
        if pipe is not None and not pipe.closed:
            pipe.close()
    os.close(child["pidfd"])
    child["pidfd"] = None
    child["join"] = {
        "schema": 1, "argv": child["argv"], "original_pid": process.pid,
        "identity": child["identity"], "exit_code": code, "original_wait_returned": True,
        "pidfd_terminal": True, "pidfd_closed": True,
        "log_closed": child["log"] is None or child["log"].closed,
        "pipes_closed": all(pipe is None or pipe.closed for pipe in
                            (process.stdin, process.stdout, process.stderr)),
        "term_sent": child["term_sent"], "kill_sent": child["kill_sent"],
    }
    return child["join"]

def successful_child(record):
    return (record.get("exit_code") == 0 and all(record.get(key) is True for key in
            ("original_wait_returned", "pidfd_terminal", "pidfd_closed", "log_closed", "pipes_closed"))
            and record.get("term_sent") is False and record.get("kill_sent") is False)

def runtime_child(plan_path, plan_sha):
    import shutil
    runtime_end = time.monotonic() + 4380
    raw, _ = read_file(plan_path)
    plan = decode(raw)
    require(os.geteuid() == 0 and sha(raw) == plan_sha
            and plan.get("purpose") == "native-prefix-qualification-runtime-owner"
            and plan.get("driver_sha256") == sha(read_file(__file__)[0])
            and plan.get("cases") == list(CASES)
            and (plan.get("runtime_budget_seconds"), plan.get("root_budget_seconds"),
                 plan.get("termination_grace_seconds")) == (4380, 4410, 15),
            "Fixed privileged runtime contract differs")
    root = Path(plan["private_root"])
    results = root / "results"
    require(Path(plan["results"]) == results and results.resolve(strict=True) == results,
            "Original root runtime result path differs")
    owner = load_module(root / "owner-helper.py", plan["owner_sha256"], "routervpn_root_runtime_owner")
    tools = {}
    for name in ("ip", "nft", "sysctl", "mount", "umount", "nsenter", "unshare"):
        found = shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin")
        require(found is not None, "Required fixed namespace tool is absent")
        path = Path(found).resolve(strict=True)
        require(path.stat().st_uid == 0 and path.stat().st_mode & 0o100, "Namespace tool is not system-owned")
        tools[name] = str(path)
    def command(argv, *, data=None, peer_fd=None):
        argv = [tools[argv[0]], *argv[1:]]
        pass_fds = ()
        if peer_fd is not None:
            argv = [tools["nsenter"], "--net=/proc/self/fd/" + str(peer_fd), "--", *argv]
            pass_fds = (peer_fd,)
        result = subprocess.run(argv, input=data, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=10, pass_fds=pass_fds, check=False)
        if result.returncode != 0:
            print(json.dumps({"fixed_namespace_argv": argv, "returncode": result.returncode,
                              "stderr": result.stderr[-4096:]}), flush=True)
            raise ValueError("Fixed namespace command failed: " + Path(argv[0]).name)
        return result.stdout
    original_net = namespace_identity("/proc/self/ns/net")
    original_mnt = namespace_identity("/proc/self/ns/mnt")
    host_net, host_mnt = namespace_identity("/proc/1/ns/net"), namespace_identity("/proc/1/ns/mnt")
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.unshare(0x40000000 | 0x00020000) == 0,
            "Fresh network and mount namespace creation failed")
    client_net, client_mnt = namespace_identity("/proc/self/ns/net"), namespace_identity("/proc/self/ns/mnt")
    require(client_net not in (original_net, host_net) and client_mnt not in (original_mnt, host_mnt),
            "Runtime did not enter distinct original namespaces")
    record = {"schema": 1, "source_head": plan["source_head"], "source_tree": plan["source_tree"],
              "projection_sha256": plan["projection_sha256"], "compiler_join_sha256": plan["compiler_join_sha256"],
              "original_network_namespace": original_net, "original_mount_namespace": original_mnt,
              "client_network_namespace": client_net, "client_mount_namespace": client_mnt,
              "host_network_namespace": host_net, "host_mount_namespace": host_mnt,
              "external_network": False, "passed": False}
    private_run_info = (root / "run").lstat()
    def private_run_current():
        current = Path("/run").lstat()
        require(stat.S_ISDIR(current.st_mode) and current.st_uid == 0
                and stat.S_IMODE(current.st_mode) == 0o700
                and os.path.samestat(current, private_run_info)
                and not os.path.lexists("/run/dbus/system_bus_socket"),
                "Private runtime mount exposed or changed the system resolver")
    mounts, created, holder, test, peer_fd, native_log = [], [], None, None, None, None
    pq_test, pq_log, alias_capture, peer_id = None, None, None, None
    original_runtime = owner.read_identity(os.getpid())
    errors, failure, link, table = [], None, False, False
    def loopback_alias():
        rows = decode(command(["ip", "-j", "address", "show", "dev", "lo"]))
        require(len(rows) == 1 and rows[0].get("ifname") == "lo"
                and type(rows[0].get("ifindex")) is int, "Original loopback identity differs")
        aliases = [row for row in rows[0].get("addr_info", [])
                   if row.get("family") == "inet" and row.get("local") == "1.1.1.1"]
        require(len(aliases) <= 1, "Payload alias is not unique")
        return rows[0]["ifindex"], aliases
    def restore_alias():
        if alias_capture is None:
            return
        index, aliases = loopback_alias()
        require(index == alias_capture["ifindex"], "Original loopback changed before alias restoration")
        if not aliases:
            command(["ip", "address", "add", "1.1.1.1/32", "dev", "lo"])
        index, aliases = loopback_alias()
        require(index == alias_capture["ifindex"] and aliases == [alias_capture["address"]],
                "Original payload alias was not restored exactly")
        record["pq_alias_restored"] = True
    def interrupted(signum, frame):
        raise InterruptedError("Original isolated runtime was cancelled")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    signal.setitimer(signal.ITIMER_REAL, max(0.001, runtime_end - time.monotonic()))
    try:
        command(["mount", "--make-rprivate", "/"])
        for source, destination in (
                (root / "worker-mount", Path("/usr/local/bin")),
                (root / "catalog", Path("/etc/router-vpn")),
                (root / "run", Path("/run"))):
            require(source.is_dir() and not source.is_symlink() and source.stat().st_uid == 0,
                    "Original root-private mount source differs")
            if not destination.exists():
                destination.mkdir(mode=0o700)
                created.append((destination, info_record(destination.lstat())))
            before = destination.lstat()
            require(stat.S_ISDIR(before.st_mode) and before.st_uid == 0 and not destination.is_symlink(),
                    "Private mount target is not an original root directory")
            command(["mount", "--bind", str(source), str(destination)])
            mounts.append((destination, info_record(before)))
        private_run_current()
        record["private_run_isolated"] = True
        for path in (Path("/etc/router-vpn"), Path("/run/router-vpn-relays")):
            require(stat.S_IMODE(path.stat().st_mode) == 0o700, "Private runtime directory mode differs")
        worker_raw, worker_info = read_file("/usr/local/bin/sing-box", limit=256 << 20)
        require(sha(worker_raw) == plan["worker_binary"]["sha256"]
                and stat.S_IMODE(worker_info.st_mode) == 0o555, "Actual private mounted worker differs")
        command(["ip", "link", "set", "lo", "up"])
        command(["sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0", "net.ipv6.conf.default.disable_ipv6=0"])
        for address in LOOPBACK_ADDRESSES:
            command(["ip", "address", "add", address + "/32", "dev", "lo"])
        holder_source = ("import os,sys,json; s=os.stat('/proc/self/ns/net'); "
                         "print(json.dumps([s.st_dev,s.st_ino]),flush=True); sys.stdin.buffer.read()")
        holder = spawn_original([tools["unshare"], "--net", "--", sys.executable, "-I", "-c", holder_source],
                                owner, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        require(select.select([holder["process"].stdout], [], [], 5)[0], "Original peer holder was not ready")
        announced = decode(holder["process"].stdout.readline(256))
        require(not child_terminal(holder, owner), "Original peer holder exited at startup")
        peer_fd = os.open("/proc/" + str(holder["process"].pid) + "/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        peer_info = os.fstat(peer_fd)
        peer_id = [peer_info.st_dev, peer_info.st_ino]
        require(announced == peer_id and peer_id not in (client_net, original_net, host_net),
                "Actual peer namespace identity differs")
        record["peer_network_namespace"] = peer_id
        require([row["ifname"] for row in decode(command(["ip", "-j", "link", "show"]))] == ["lo"],
                "Fresh isolated client namespace has unexpected interfaces")
        command(["ip", "link", "add", "rv-root", "type", "veth", "peer", "name", "rv-peer"])
        link = True
        for name in ("rv-root", "rv-peer"):
            command(["ip", "link", "set", name, "mtu", "9000"])
        command(["ip", "link", "set", "rv-peer", "netns", str(holder["process"].pid)])
        command(["ip", "address", "add", "198.18.10.1/30", "dev", "rv-root"])
        command(["sysctl", "-qw", "net.ipv6.conf.rv-root.disable_ipv6=1"])
        command(["ip", "link", "set", "rv-root", "up"])
        command(["sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1",
                 "net.ipv4.ip_forward=1", "net.ipv4.conf.all.send_redirects=0",
                 "net.ipv4.conf.default.send_redirects=0"], peer_fd=peer_fd)
        command(["ip", "link", "set", "lo", "up"], peer_fd=peer_fd)
        command(["ip", "address", "add", "198.19.100.1/32", "dev", "lo"], peer_fd=peer_fd)
        command(["ip", "address", "add", "198.18.10.2/30", "dev", "rv-peer"], peer_fd=peer_fd)
        command(["ip", "link", "set", "rv-peer", "up"], peer_fd=peer_fd)
        command(["sysctl", "-qw", "net.ipv4.conf.rv-peer.send_redirects=0"], peer_fd=peer_fd)
        for address in RETURN_ADDRESSES:
            command(["ip", "route", "add", address + "/32", "via", "198.18.10.1", "dev", "rv-peer"], peer_fd=peer_fd)
        command(["ip", "route", "add", "198.19.100.1/32", "via", "198.18.10.2", "dev", "rv-root", "src", "198.18.10.1"])
        command(["ip", "route", "add", "default", "via", "198.18.10.2", "dev", "rv-root", "src", "198.18.10.1"])
        command(["nft", "-f", "-"], data=NFT_SCRIPT, peer_fd=peer_fd)
        table = True
        def topology():
            return {
                "client_addresses": decode(command(["ip", "-j", "address", "show"])),
                "client_routes": decode(command(["ip", "-j", "route", "show", "table", "all"])),
                "client_rules": decode(command(["ip", "-j", "rule", "show"])),
                "peer_routes": decode(command(["ip", "-j", "route", "show", "table", "all"], peer_fd=peer_fd)),
                "peer_rules": decode(command(["ip", "-j", "rule", "show"], peer_fd=peer_fd)),
            }
        baseline = topology()
        record["original_topology"] = baseline
        require(all(row.get("mtu") == 9000 for row in baseline["client_addresses"] if row["ifname"] == "rv-root"),
                "Original physical veth MTU differs")
        for name in ("tcp_ports", "udp_ports"):
            data = decode(command(["nft", "-j", "list", "set", "ip", "rv_selected", name], peer_fd=peer_fd))
            sets = [row["set"] for row in data["nftables"] if "set" in row]
            require(len(sets) == 1 and sets[0].get("elem", []) == [], "Original namespace port set is not empty")
        test_path = Path(plan["test_binary"]["path"])
        test_raw, test_info = read_file(test_path, limit=256 << 20)
        require(sha(test_raw) == plan["test_binary"]["sha256"] and stat.S_IMODE(test_info.st_mode) == 0o555,
                "Actual root-copied native test differs")
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
               "HOME": str(root), "TMPDIR": str(root / "tmp"),
               "GOMAXPROCS": "1", "GOGC": "100", "GOMEMLIMIT": "384MiB",
               "ROUTERVPN_COMPACT_SOURCE_HEAD": plan["source_head"],
               "ROUTERVPN_COMPACT_PROJECTION_SHA256": plan["projection_sha256"],
               "ROUTERVPN_COMPACT_RECEIPTS": str(results),
               "ROUTERVPN_COMPACT_PEER_NETNS_FD": str(peer_fd),
               "ROUTERVPN_COMPACT_PEER_NETNS_DEV": str(peer_info.st_dev),
               "ROUTERVPN_COMPACT_PEER_NETNS_INO": str(peer_info.st_ino),
               "ROUTERVPN_COMPACT_WORKER_SHA256": plan["worker_binary"]["sha256"]}
        native_log = (results / "native.log").open("xb")
        test = spawn_original([str(test_path), "-test.run=^TestCompactAppend$", "-test.timeout=600s", "-test.v"],
                              owner, log=native_log, env=env, pass_fds=(peer_fd,))
        test_join = join_child(test, owner, seconds=600, retire=True)
        write_json(results / "test-join.json", test_join)
        require(successful_child(test_join), "Original native test did not join successfully")
        private_run_current()
        require(not child_terminal(holder, owner), "Original peer holder exited before native completion")
        rows, totals = case_receipts(read_file(results / "compact-cases.jsonl")[0],
                                    plan["source_head"], plan["projection_sha256"])
        record["totals"] = totals
        record["complete_case"] = complete_receipt(
            read_file(results / "compact-complete.json", limit=2 << 20)[0],
            plan["source_head"], plan["projection_sha256"])
        record["complete_ss_case"] = complete_receipt(
            read_file(results / "compact-complete-ss.json", limit=2 << 20)[0],
            plan["source_head"], plan["projection_sha256"], COMPLETE_SS_CASE_CONTRACT)
        record["complete_ss_only_case"] = complete_receipt(
            read_file(results / "compact-complete-ss-only.json", limit=2 << 20)[0],
            plan["source_head"], plan["projection_sha256"], COMPLETE_SS_ONLY_CASE_CONTRACT)
        record["complete_hy2_case"] = complete_receipt(
            read_file(results / "compact-complete-hy2.json", limit=2 << 20)[0],
            plan["source_head"], plan["projection_sha256"], COMPLETE_HY2_CASE_CONTRACT)
        record["complete_hy2_retained_case"] = complete_receipt(
            read_file(results / "compact-complete-hy2-retained.json", limit=2 << 20)[0],
            plan["source_head"], plan["projection_sha256"], COMPLETE_HY2_RETAINED_CASE_CONTRACT)
        record["compact_final_topology"] = topology()
        require(record["compact_final_topology"] == baseline, "Original compact topology was not restored")
        record["compact_children_joined"] = runtime_children_joined(
            owner, original_runtime, holder, (client_net, client_mnt, peer_id))
        for name in ("tcp_ports", "udp_ports"):
            data = decode(command(["nft", "-j", "list", "set", "ip", "rv_selected", name], peer_fd=peer_fd))
            sets = [row["set"] for row in data["nftables"] if "set" in row]
            require(len(sets) == 1 and sets[0].get("elem", []) == [],
                    "Original compact peer ports remain before PQ admission")
        # The new phase follows the actual original append and complete child/group join.
        # Its 3600-second parent is inside a separate 3610-second test wait;
        # leave the enclosing owner its own restoration allowance.
        require(time.monotonic() + 3610 + 30 <= runtime_end,
                "Original runtime cannot admit the bounded PQ phase and its retirement")
        require(plan["pq_input"]["schema"] == 1
                and plan["pq_input"]["source_head"] == plan["source_head"]
                and plan["pq_input"]["projection_sha256"] == plan["projection_sha256"]
                and set(plan["pq_binaries"]) == {"awg", "xray", "rosenpass"},
                "Original PQ phase plan differs")
        for value in plan["pq_binaries"].values():
            actual, info = read_file(value["path"], limit=256 << 20)
            require(len(actual) == value["bytes"] and sha(actual) == value["sha256"]
                    and stat.S_IMODE(info.st_mode) == 0o555,
                    "Actual original reference executable changed before the PQ phase")
        pq_work = root / "pq-work"
        pq_work.mkdir(mode=0o700)
        pq_work_info = pq_work.lstat()
        input_path, tools_path = results / "pq-inputs.json", results / "pq-tools.json"
        write_json(input_path, plan["pq_input"])
        write_json(tools_path, {
            "schema": 1, "source_head": plan["source_head"], "projection_sha256": plan["projection_sha256"],
            "work": str(pq_work), "namespace": {"device": client_net[0], "inode": client_net[1]},
            "binaries": plan["pq_binaries"]})
        input_raw, input_info = read_file(input_path, limit=4 << 20)
        tools_raw, _ = read_file(tools_path, limit=65536)
        admission = pq_admission(input_raw, tools_raw, info_record(input_info), plan, client_net)
        record["pq_admission"] = admission
        alias_index, aliases = loopback_alias()
        require(len(aliases) == 1 and aliases[0].get("prefixlen") == 32,
                "Original isolated payload alias is missing")
        alias_capture = {"ifindex": alias_index, "address": aliases[0]}
        record["pq_original_alias"] = alias_capture
        command(["ip", "address", "del", "1.1.1.1/32", "dev", "lo"])
        alias_index, aliases = loopback_alias()
        require(alias_index == alias_capture["ifindex"] and not aliases,
                "The captured payload alias remains local before the PQ TUN phase")
        record["pq_alias_removed"] = True
        pq_env = {**env, "ROUTERVPN_COMPACT_PQ_INPUTS": str(input_path),
                  "ROUTERVPN_COMPACT_PQ_INPUTS_SHA256": admission["sha256"],
                  "ROUTERVPN_COMPACT_PQ_TOOLS": str(tools_path),
                  "ROUTERVPN_COMPACT_PQ_TOOLS_SHA256": admission["tools_sha256"]}
        pq_log = (results / "pq-native.log").open("xb")
        pq_test = spawn_original(
            [str(test_path), "-test.run=^TestNativePQQualification$", "-test.timeout=3610s", "-test.v"],
            owner, log=pq_log, env=pq_env, pass_fds=(peer_fd,))
        pq_join = join_child(pq_test, owner, seconds=3610, retire=True)
        write_json(results / "pq-test-join.json", pq_join)
        record["pq_children_joined"] = runtime_children_joined(
            owner, original_runtime, holder, (client_net, client_mnt, peer_id))
        require(successful_child(pq_join), "Original PQ qualification child did not join successfully")
        require(read_file(input_path, limit=4 << 20)[0] == input_raw
                and read_file(tools_path, limit=65536)[0] == tools_raw
                and info_record(input_path.lstat()) == info_record(input_info),
                "Original PQ phase inputs changed")
        record["pq_phase"] = pq_phase_receipt(
            read_file(results / "compact-pq.json", limit=16 << 20)[0],
            plan["source_head"], plan["projection_sha256"], admission)
        require(os.path.samestat(pq_work_info, pq_work.lstat()) and not any(pq_work.iterdir()),
                "Original PQ phase private files remain after successful retirement")
        restore_alias()
        private_run_current()
        record["final_topology"] = topology()
        require(pq_topology_equal(baseline, record["final_topology"]),
                "Original physical topology was not restored after the PQ phase")
        for name in ("tcp_ports", "udp_ports"):
            data = decode(command(["nft", "-j", "list", "set", "ip", "rv_selected", name], peer_fd=peer_fd))
            sets = [row["set"] for row in data["nftables"] if "set" in row]
            require(len(sets) == 1 and sets[0].get("elem", []) == [], "Actual owned peer port set was not retired")
        require(namespace_identity("/proc/self/ns/net") == client_net
                and namespace_identity("/proc/self/ns/mnt") == client_mnt
                and namespace_identity("/proc/" + str(holder["process"].pid) + "/ns/net") == peer_id,
                "Original runtime namespace identity changed")
        require(sha(read_file(test_path, limit=256 << 20)[0]) == plan["test_binary"]["sha256"]
                and sha(read_file("/usr/local/bin/sing-box", limit=256 << 20)[0]) == plan["worker_binary"]["sha256"],
                "Actual runtime executable changed")
        record["measurements_passed"] = True
    except BaseException as error:
        failure = {"type": type(error).__name__, "message": str(error)[:2048]}
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.setitimer(signal.ITIMER_REAL, 0)
        for child, name in ((pq_test, "pq-test"), (test, "test")):
            if child is not None and child.get("join") is None:
                try:
                    join_child(child, owner, retire=True)
                except BaseException as error:
                    errors.append(name + "-join:" + type(error).__name__)
            if child is not None and child.get("join") is not None and not (results / (name + "-join.json")).exists():
                write_json(results / (name + "-join.json"), child["join"])
        for stream in (pq_log, native_log):
            if stream is not None and not stream.closed:
                stream.close()
        native_joined = all(child is None or child.get("join") is not None for child in (test, pq_test))
        if native_joined and holder is not None:
            try:
                runtime_children_joined(owner, original_runtime, holder,
                                        [value for value in (client_net, client_mnt, peer_id) if value is not None])
            except BaseException as error:
                native_joined = False
                errors.append("original-descendants:" + type(error).__name__)
        if native_joined and alias_capture is not None:
            try:
                restore_alias()
            except BaseException as error:
                errors.append("payload-alias:" + type(error).__name__)
        if not native_joined:
            errors.append("original native child remains retained for root-group retirement")
        if table and peer_fd is not None and native_joined:
            try:
                command(["nft", "delete", "table", "ip", "rv_selected"], peer_fd=peer_fd)
                record["owned_firewall_removed"] = True
            except BaseException as error:
                errors.append("firewall:" + type(error).__name__)
        if link and native_joined:
            try:
                command(["ip", "link", "delete", "rv-root"])
                require([row["ifname"] for row in decode(command(["ip", "-j", "link", "show"]))] == ["lo"],
                        "Owned runtime interface remained")
                record["owned_veth_removed"] = True
            except BaseException as error:
                errors.append("veth:" + type(error).__name__)
        if holder is not None and native_joined:
            try:
                holder["process"].stdin.close()
                holder_join = join_child(holder, owner, retire=True)
                write_json(results / "holder-join.json", holder_join)
                require(successful_child(holder_join), "Original peer holder required forced retirement")
            except BaseException as error:
                errors.append("holder:" + type(error).__name__)
        if peer_fd is not None and native_joined:
            try:
                os.close(peer_fd)
                record["peer_namespace_fd_closed"] = True
            except BaseException as error:
                errors.append("peer-fd:" + type(error).__name__)
        for target, before in reversed(mounts if native_joined else []):
            try:
                command(["umount", str(target)])
                current = info_record(target.lstat())
                require((current["st_dev"], current["st_ino"]) == (before["st_dev"], before["st_ino"]),
                        "Original mount target changed after unmount")
            except BaseException as error:
                errors.append("mount:" + type(error).__name__)
        for target, before in reversed(created if native_joined else []):
            try:
                current = info_record(target.lstat())
                require((current["st_dev"], current["st_ino"]) == (before["st_dev"], before["st_ino"]),
                        "Owned mountpoint changed before retirement")
                target.rmdir()
            except BaseException as error:
                errors.append("mountpoint:" + type(error).__name__)
        record.update(failure=failure, cleanup_errors=errors,
                      private_mounts_restored=native_joined and not any(item.startswith(("mount:", "mountpoint:")) for item in errors))
        record["passed"] = (failure is None and not errors and record.get("measurements_passed") is True
                            and record.get("owned_firewall_removed") is True
                            and record.get("owned_veth_removed") is True
                            and record.get("peer_namespace_fd_closed") is True)
        write_json(results / "namespace-result.json", record)
    require(record["passed"], "Original isolated native runtime failed")

def namespace_users(identities):
    wanted = {tuple(value) for value in identities}
    users = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            for kind in ("net", "mnt"):
                if tuple(namespace_identity(entry / "ns" / kind)) in wanted:
                    users.append({"pid": int(entry.name), "kind": kind})
            for fd in (entry / "fd").iterdir():
                try:
                    info = fd.stat()
                    if (info.st_dev, info.st_ino) in wanted:
                        users.append({"pid": int(entry.name), "fd": int(fd.name)})
                except (FileNotFoundError, ProcessLookupError):
                    pass
        except (FileNotFoundError, ProcessLookupError):
            pass
    return users

def root_runtime(plan_path, plan_sha):
    require(os.geteuid() == 0 and re.fullmatch("[1-9][0-9]*", os.environ.get("SUDO_UID", "")),
            "The fixed runtime handoff requires the actual sudo caller")
    caller_uid = int(os.environ["SUDO_UID"])
    plan_path = Path(plan_path)
    raw, caller_info = read_file(plan_path, uid=caller_uid, limit=1 << 20)
    require(sha(raw) == plan_sha and stat.S_IMODE(caller_info.st_mode) == 0o600,
            "Original caller handoff bytes/mode differ")
    handoff = decode(raw)
    require(set(handoff) == {"schema", "purpose", "source_head", "source_tree", "projection_sha256",
                            "test_binary", "worker_binary", "cases", "output_dir", "compiler_join_sha256"}
            and handoff["schema"] == 1 and handoff["purpose"] == "native-prefix-qualification-runtime"
            and handoff["cases"] == list(CASES) and hexsha(handoff["source_head"], 40)
            and hexsha(handoff["source_tree"], 40) and hexsha(handoff["projection_sha256"]),
            "Fixed native runtime handoff shape differs")
    destination = Path(handoff["output_dir"])
    output = destination.parent
    require(destination == output / "runtime" and plan_path == output / "runtime-handoff.json"
            and output.is_absolute() and output.resolve(strict=True) == output
            and output.stat().st_uid == caller_uid and stat.S_IMODE(output.stat().st_mode) == 0o700
            and destination.is_dir() and not destination.is_symlink()
            and destination.stat().st_uid == caller_uid and not any(destination.iterdir()),
            "Original caller output is not a fresh private directory")
    root = Path(tempfile.mkdtemp(prefix="routervpn-native-prefix-root-", dir="/tmp"))
    for name in ("inputs", "results", "runtime-owner", "bin", "pq-bin", "worker-mount", "catalog", "run", "tmp"):
        (root / name).mkdir(mode=0o700)
    (root / "run/router-vpn-relays").mkdir(mode=0o700)
    map_raw = read_file(output / "source-map.json", uid=caller_uid)[0]
    tree_raw = read_file(output / "source-tree.json", uid=caller_uid)[0]
    source_map, tree = decode(map_raw), decode(tree_raw)
    verify_source_records(source_map, tree, handoff["source_head"])
    require(tree["source_tree"] == handoff["source_tree"], "Runtime source tree differs")
    repo = Path(tree["private_source_path"])
    require(repo.resolve(strict=True) == repo and Path(__file__).resolve() == repo / ADAPTER_PATH,
            "The actual root handoff did not use the captured current adapter")
    adapter_raw, _ = read_file(repo / ADAPTER_PATH, uid=caller_uid)
    owner_raw, _ = read_file(repo / OWNER_PATH, uid=caller_uid)
    require(sha(adapter_raw) == source_map[ADAPTER_PATH] and sha(owner_raw) == source_map[OWNER_PATH],
            "Actual source adapter/owner changed")
    write_bytes(root / "adapter.py", adapter_raw)
    write_bytes(root / "owner-helper.py", owner_raw)
    owner = load_module(root / "owner-helper.py", sha(owner_raw), "routervpn_privileged_original_owner")
    preserved = {}
    source_names = ["source-map.json", "source-tree.json", "runtime-handoff.json",
                    "compile/plan.json", "compile/preparation.json", "compile/projection.json", "compile/native-pq-input.json",
                    "compile/compiler-result.json", "compile/owner.json",
                    "compile/original-compiler-start.json", "compile/original-compiler.log",
                    "compile/original-compiler-join.json"]
    source_names += ["peer/" + name for name in PEER_METADATA]
    for name in source_names:
        value, before = read_file(output / name, uid=caller_uid)
        target = root / "inputs" / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        actual = write_bytes(target, value)
        preserved[name] = {"sha256": sha(value), "original_ci_identity": info_record(before),
                           "original_ci_path": str(output / name), "root_copy_path": str(target),
                           "root_copy_identity": actual}
    peer_raw = {name: read_file(root / "inputs" / "peer" / name)[0] for name in PEER_METADATA}
    peer_index, _, _, _ = peer_records(owner, peer_raw, map_raw, tree_raw, handoff["source_head"])
    compile_raw = read_file(root / "inputs/compile/plan.json")[0]
    compile_plan = decode(compile_raw)
    compile_result = decode(read_file(root / "inputs/compile/compiler-result.json")[0])
    compile_join_raw = read_file(root / "inputs/compile/original-compiler-join.json")[0]
    compile_join = decode(compile_join_raw)
    require(sha(compile_join_raw) == handoff["compiler_join_sha256"]
            and compile_plan.get("purpose") == "native-prefix-qualification-compile"
            and compile_plan.get("runner_uid") == caller_uid
            and compile_plan.get("driver_sha256") == sha(adapter_raw)
            and compile_plan.get("source_head") == handoff["source_head"]
            and compile_plan.get("source_tree") == handoff["source_tree"]
            and compile_plan.get("cases") == list(CASES)
            and compile_result.get("plan_sha256") == sha(compile_raw)
            and compile_result.get("projection_sha256") == handoff["projection_sha256"]
            and sha(read_file(root / "inputs/compile/projection.json")[0]) == handoff["projection_sha256"]
            and compile_result.get("status") == "passed" and compile_result.get("runtime_qualified") is False,
            "Actual successful native compilation is not bound to the runtime handoff")
    validate_join(owner, compile_join, compile_raw, sha(adapter_raw),
                  read_file(root / "inputs/compile/original-compiler.log")[0])
    native_pq = decode(read_file(root / "inputs/compile/native-pq-input.json")[0])
    require(native_pq == compile_plan.get("native_pq"), "Original native PQ link admission changed at handoff")
    verify_native_pq_record(native_pq, repo, source_map, uid=caller_uid)
    require(compile_plan.get("pq_awg") == pq_generated_presets(repo, source_map, uid=caller_uid),
            "Original generated AWG presets changed at privileged handoff")
    projection = decode(read_file(root / "inputs/compile/projection.json")[0])
    link = {"admission_sha256": sha(read_file(root / "inputs/compile/native-pq-input.json")[0]),
            "factory_sources": decode(native_pq["capture_json"])["factory_sources"],
            "archive": {"sha256": decode(native_pq["library_json"])["sha256"],
                        "bytes": decode(native_pq["library_json"])["size"]},
            "environment": native_pq_environment(native_pq)}
    require(projection.get("native_pq_link") == link and compile_result.get("native_pq_link") == link,
            "Actual qualification binaries are not bound to the original native PQ archive")
    peer_binaries = {}
    for label, member in (("awg", "bin/passive-native-peer"), ("xray", "bin/reference-xray"),
                          ("rosenpass", "bin/reference-rosenpass")):
        binary = peer_index["binaries"][label]
        source = Path(compile_plan["peer_output"]) / member
        value, before = read_file(source, uid=caller_uid, limit=256 << 20)
        require(binary["member"] == member and sha(value) == binary["sha256"]
                and peer_index["files"][member] == {"sha256": sha(value), "bytes": len(value)}
                and info_record(before) == binary["delivered_ci_identity"] and before.st_mode & 0o100,
                "Actual original reference executable changed before root copy")
        target = root / "pq-bin" / label
        copied = write_bytes(target, value, mode=0o555)
        peer_binaries[label] = {"path": str(target), "sha256": sha(value), "bytes": len(value),
                                "member": member, "original_ci_path": str(source),
                                "original_ci_identity": info_record(before), "root_copy_identity": copied}
    binaries = {}
    for label, target in (("test", root / "bin/native-append.test"),
                          ("worker", root / "worker-mount/sing-box")):
        value = handoff[label + "_binary"]
        require(set(value) == {"path", "sha256"} and value["path"] == compile_result["binaries"][label]["path"]
                and value["sha256"] == compile_result["binaries"][label]["sha256"],
                "Runtime binary path/hash differs from the original compilation")
        binary_raw, before = read_file(value["path"], uid=caller_uid, limit=256 << 20)
        require(sha(binary_raw) == value["sha256"]
                and info_record(before) == compile_result["binaries"][label]["original_ci_identity"],
                "Actual original compiled binary identity changed")
        copied = write_bytes(target, binary_raw, mode=0o555)
        binaries[label] = {"path": str(target), "sha256": sha(binary_raw), "bytes": len(binary_raw),
                           "original_ci_path": value["path"], "original_ci_identity": info_record(before),
                           "root_copy_identity": copied}
    relocation = {"schema": 1, "purpose": "native-prefix-runtime-root-copy",
                  "source_head": handoff["source_head"], "source_tree": handoff["source_tree"],
                  "projection_sha256": handoff["projection_sha256"],
                  "caller_uid_observed": caller_uid, "actual_runtime_uid": os.geteuid(),
                  "original_handoff_identity": info_record(caller_info), "handoff_sha256": plan_sha,
                  "compiler_join_sha256": handoff["compiler_join_sha256"],
                  "raw_receipts_unchanged": True, "files": preserved, "binaries": binaries,
                  "pq_binaries": peer_binaries}
    write_json(root / "root-copy.json", relocation)
    host_ids = [namespace_identity("/proc/self/ns/net"), namespace_identity("/proc/self/ns/mnt")]
    runtime_plan = {
        "schema": 1, "purpose": "native-prefix-qualification-runtime-owner",
        "inherited_owner_implementation_kind": "new-independent-peer-compilation",
        "source_head": handoff["source_head"], "source_tree": handoff["source_tree"],
        "projection_sha256": handoff["projection_sha256"],
        "compiler_join_sha256": handoff["compiler_join_sha256"],
        "private_root": str(root), "results": str(root / "results"),
        "stage": str(root / "runtime-owner"), "master": str(root / "runtime-owner/owner.json"),
        "driver_sha256": sha(adapter_raw), "owner_sha256": sha(owner_raw), "cases": list(CASES),
        "test_binary": {"path": binaries["test"]["path"], "sha256": binaries["test"]["sha256"]},
        "worker_binary": {"path": binaries["worker"]["path"], "sha256": binaries["worker"]["sha256"]},
        "pq_input": {"schema": 1, "source_head": handoff["source_head"],
                     "projection_sha256": handoff["projection_sha256"],
                     "sources": source_map, "awg": compile_plan["pq_awg"]},
        "pq_binaries": {label: {key: value[key] for key in ("path", "sha256", "bytes")}
                        for label, value in peer_binaries.items()},
        "runtime_budget_seconds": 4380, "root_budget_seconds": 4410, "termination_grace_seconds": 15,
    }
    create_master(Path(runtime_plan["master"]), runtime_plan["purpose"])
    runtime_plan_path = root / "runtime-plan.json"
    write_json(runtime_plan_path, runtime_plan)
    actual_plan_raw = read_file(runtime_plan_path)[0]
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
           "HOME": str(root), "TMPDIR": str(root / "tmp"), "PYTHONDONTWRITEBYTECODE": "1"}
    h = None
    result = {"schema": 1, "purpose": "native-prefix-qualification-runtime",
              "source_head": handoff["source_head"], "source_tree": handoff["source_tree"],
              "projection_sha256": handoff["projection_sha256"],
              "compiler_join_sha256": handoff["compiler_join_sha256"],
              "root_copy_sha256": sha(read_file(root / "root-copy.json")[0]),
              "runtime_plan_sha256": sha(actual_plan_raw), "passed": False, "runtime_qualified": False}
    try:
        require(stat.S_ISFIFO(os.fstat(0).st_mode), "Original caller control is not the retained pipe")
        os.set_blocking(0, False)
        argv = [sys.executable, "-B", str(root / "adapter.py"), str(runtime_plan_path), sha(actual_plan_raw)]
        h = owner.start(runtime_plan_path, sha(actual_plan_raw), root / "adapter.py",
                        argv, runtime_plan["master"], env)
        cancel_bytes = b""
        while h["join"] is None:
            if select.select([0], [], [], 0)[0]:
                chunk = os.read(0, 64)
                cancel_bytes += chunk
                require(chunk and len(cancel_bytes) <= 7 and b"CANCEL\n".startswith(cancel_bytes),
                        "Original caller control channel changed or closed")
                if cancel_bytes == b"CANCEL\n":
                    owner.retire_original(h, "original caller cancellation")
            if CANCELLED:
                owner.retire_original(h, CANCELLED)
            else:
                owner.observe(h)
            if h["join"] is None:
                time.sleep(0.2)
        owner.accepted_join(h["join"])
        require(not cancel_bytes and CANCELLED is None, "Original runtime handoff was cancelled")
        ns_raw = read_file(root / "results/namespace-result.json")[0]
        ns = decode(ns_raw)
        require(ns.get("passed") is True and ns.get("cleanup_errors") == []
                and ns.get("private_run_isolated") is True
                and ns.get("private_mounts_restored") is True
                and ns.get("owned_firewall_removed") is True
                and ns.get("owned_veth_removed") is True
                and ns.get("peer_namespace_fd_closed") is True
                and ns.get("pq_alias_removed") is True and ns.get("pq_alias_restored") is True
                and ns.get("compact_final_topology") == ns.get("original_topology")
                and pq_topology_equal(ns["original_topology"], ns["final_topology"]),
                "Original namespace/runtime cleanup did not pass")
        rows, totals = case_receipts(read_file(root / "results/compact-cases.jsonl")[0],
                                    handoff["source_head"], handoff["projection_sha256"])
        complete = complete_receipt(read_file(root / "results/compact-complete.json", limit=2 << 20)[0],
                                    handoff["source_head"], handoff["projection_sha256"])
        require(ns.get("complete_case") == complete, "Original complete Local receipt changed after the namespace join")
        complete_ss = complete_receipt(read_file(root / "results/compact-complete-ss.json", limit=2 << 20)[0],
                                       handoff["source_head"], handoff["projection_sha256"], COMPLETE_SS_CASE_CONTRACT)
        require(ns.get("complete_ss_case") == complete_ss,
                "Original complete Shadowsocks Local receipt changed after the namespace join")
        complete_ss_only = complete_receipt(read_file(root / "results/compact-complete-ss-only.json", limit=2 << 20)[0],
                                            handoff["source_head"], handoff["projection_sha256"], COMPLETE_SS_ONLY_CASE_CONTRACT)
        require(ns.get("complete_ss_only_case") == complete_ss_only,
                "Original complete SS-only Local receipt changed after the namespace join")
        complete_hy2 = complete_receipt(read_file(root / "results/compact-complete-hy2.json", limit=2 << 20)[0],
                                        handoff["source_head"], handoff["projection_sha256"], COMPLETE_HY2_CASE_CONTRACT)
        require(ns.get("complete_hy2_case") == complete_hy2,
                "Original complete HY2 final receipt changed after the namespace join")
        complete_hy2_retained = complete_receipt(read_file(root / "results/compact-complete-hy2-retained.json", limit=2 << 20)[0],
                                                 handoff["source_head"], handoff["projection_sha256"], COMPLETE_HY2_RETAINED_CASE_CONTRACT)
        require(ns.get("complete_hy2_retained_case") == complete_hy2_retained,
                "Original complete retained-HY2 final receipt changed after the namespace join")
        input_raw, input_info = read_file(root / "results/pq-inputs.json", limit=4 << 20)
        tools_raw, _ = read_file(root / "results/pq-tools.json", limit=65536)
        admission = pq_admission(input_raw, tools_raw, info_record(input_info),
                                 runtime_plan, ns["client_network_namespace"])
        require(ns.get("pq_admission") == admission
                and successful_child(decode(read_file(root / "results/pq-test-join.json")[0])),
                "Original PQ phase admission or actual child join differs")
        pq = pq_phase_receipt(read_file(root / "results/compact-pq.json", limit=16 << 20)[0],
                              handoff["source_head"], handoff["projection_sha256"], admission)
        require(ns.get("pq_phase") == pq, "Original PQ phase receipt changed after namespace retirement")
        identities = [ns["client_network_namespace"], ns["client_mount_namespace"], ns["peer_network_namespace"]]
        users = namespace_users(identities)
        require(users == [], "An original runtime namespace still has an actual user")
        require([namespace_identity("/proc/self/ns/net"), namespace_identity("/proc/self/ns/mnt")] == host_ids,
                "The privileged supervisor namespace changed")
        result.update(passed=True, runtime_qualified=True, totals=totals, complete_case=complete, complete_ss_case=complete_ss,
                      complete_ss_only_case=complete_ss_only, complete_hy2_case=complete_hy2,
                      complete_hy2_retained_case=complete_hy2_retained, pq_phase=pq,
                      namespace_result_sha256=sha(ns_raw), namespace_users=users,
                      original_root_join_sha256=sha(read_file(root / "runtime-owner/original-compiler-join.json")[0]),
                      original_supervisor_namespace_unchanged=True)
    except BaseException as error:
        result["failure"] = {"type": type(error).__name__, "message": str(error)[:2048]}
        if h is None and owner.OWNERS:
            h = owner.OWNERS[-1]
        if h is not None and h.get("join") is None and h.get("process") is not None:
            try:
                owner.retire_original(h, "original privileged runtime supervisor failure")
            except BaseException as cleanup_error:
                result["retirement_failure"] = type(cleanup_error).__name__
    finally:
        write_json(root / "runtime-result.json", result)
        exports = {"runtime-result.json": root / "runtime-result.json",
                   "runtime-plan.json": runtime_plan_path, "root-copy.json": root / "root-copy.json"}
        for folder in ("runtime-owner", "results"):
            for path in sorted((root / folder).rglob("*")):
                if path.is_file() and not path.is_symlink():
                    exports[folder + "/" + path.relative_to(root / folder).as_posix()] = path
        delivered = {}
        for name, path in exports.items():
            value, before = read_file(path)
            target = destination / name
            if not target.parent.exists():
                target.parent.mkdir(mode=0o700, parents=True)
                current = target.parent
                while current != destination:
                    os.chown(current, caller_uid, -1)
                    current = current.parent
            after = write_bytes(target, value, uid=caller_uid)
            delivered[name] = {"sha256": sha(value), "bytes": len(value), "original_root_path": str(path),
                               "original_root_identity": info_record(before), "delivered_identity": after}
        write_bytes(destination / "delivery.json", (json.dumps({
            "schema": 1, "purpose": "native-prefix-runtime-evidence-delivery",
            "caller_uid_observed": caller_uid, "raw_receipts_unchanged": True,
            "files": delivered}, sort_keys=True, indent=2) + "\n").encode(), uid=caller_uid)
    require(result["passed"], "Original privileged runtime failed")

def sudo_runtime(output, handoff, owner, driver):
    import shutil
    plan_path = output / "runtime-handoff.json"
    write_json(plan_path, handoff)
    sudo = shutil.which("sudo", path="/usr/bin:/bin")
    require(sudo is not None, "The fixed system sudo command is absent")
    sudo = Path(sudo).resolve(strict=True)
    require(sudo.stat().st_uid == 0, "The fixed sudo command is not system-owned")
    argv = [str(sudo), "-n", "--", sys.executable, "-B", str(driver),
            "--root-runtime", str(plan_path), sha(read_file(plan_path)[0])]
    log = (output / "sudo.log").open("xb")
    process, descriptor, original_identity = None, None, None
    started, sent, failure, terminal = time.monotonic(), False, None, False
    stdin_close_failure = None
    def send_cancellation():
        nonlocal sent
        if process is not None and not sent:
            try:
                process.stdin.write(b"CANCEL\n")
                process.stdin.flush()
                sent = True
            except (BrokenPipeError, OSError):
                pass
    try:
        process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=log,
                                   stderr=subprocess.STDOUT, start_new_session=True)
        descriptor = os.pidfd_open(process.pid)
        original_identity = owner.read_identity(process.pid)
        # The privileged supervisor owns4410/15 itself. The runner never
        # signals or reconstructs privileged descendants from recorded PIDs.
        while True:
            require(process.returncode is None and owner.read_identity(process.pid) == original_identity,
                    "Original sudo child identity changed")
            if CANCELLED:
                send_cancellation()
            if select.select([descriptor], [], [], 0.2)[0]:
                terminal = True
                if owner.group_members({"process": process}) == []:
                    break
                failure = "Original sudo exited with remaining original group members"
                send_cancellation()
                time.sleep(0.2)
        code = process.wait(timeout=0)
        require(code == 0 and not sent and CANCELLED is None and failure is None,
                "Actual privileged handoff did not pass")
    except BaseException as error:
        failure = type(error).__name__ + ": " + str(error)[:2048]
        send_cancellation()
    finally:
        # Preserve and join the actual sudo object on every failure path.
        # Root cancellation, never a reconstructed PID, retires its runtime.
        if process is not None and process.returncode is None:
            if descriptor is None:
                process.wait()
            else:
                while not select.select([descriptor], [], [], 0.2)[0]:
                    pass
                terminal = True
                while owner.group_members({"process": process}):
                    time.sleep(0.2)
                process.wait(timeout=0)
        if process is not None and process.stdin is not None and not process.stdin.closed:
            try:
                process.stdin.close()
            except BrokenPipeError as error:
                # A failed child can exit before buffered cancellation is flushed.
                # Retain both failures and still close the original log and pidfd.
                stdin_close_failure = type(error).__name__ + ": " + str(error)[:2048]
                failure = failure or stdin_close_failure
        stdin_closed = process is not None and process.stdin is not None and process.stdin.closed
        log.close()
        if descriptor is not None:
            os.close(descriptor)
        receipt = {
            "schema": 1, "purpose": "native-prefix-privileged-handoff", "argv": argv,
            "original_pid": process.pid if process is not None else None, "identity": original_identity,
            "exit_code": process.returncode if process is not None else None,
            "original_wait_returned": process is not None and process.returncode is not None,
            "pidfd_terminal": terminal, "pidfd_closed": descriptor is not None,
            "log_closed": log.closed, "stdin_closed": stdin_closed,
            "stdin_close_failure": stdin_close_failure,
            "original_group_members": [] if process is not None and descriptor is not None else None,
            "caller_cancellation_sent": sent, "elapsed_seconds": time.monotonic() - started,
            "handoff_sha256": sha(read_file(plan_path)[0]), "log_sha256": sha(read_file(output / "sudo.log")[0]),
            "status": "passed" if failure is None and process is not None and process.returncode == 0
                       and terminal and stdin_closed and not sent and CANCELLED is None else "failed",
            "failure": failure,
        }
        write_json(output / "sudo-join.json", receipt)
    require(receipt["status"] == "passed", "Actual privileged runtime handoff failed")

NATIVE_FILES = {
    "source-map.json", "source-tree.json", "adapter-source.py", "owner-helper.py", "preparer-source.py",
    "peer-input-readback.json", "runtime-handoff.json", "sudo.log", "sudo-join.json",
    "compile/plan.json", "compile/owner.json", "compile/original-compiler-start.json",
    "compile/original-compiler.log", "compile/original-compiler-join.json",
    "compile/preparation.json", "compile/projection.json", "compile/native-pq-input.json", "compile/compiler-result.json",
    "runtime/runtime-plan.json", "runtime/root-copy.json", "runtime/runtime-result.json", "runtime/delivery.json",
    "runtime/runtime-owner/owner.json", "runtime/runtime-owner/original-compiler-start.json",
    "runtime/runtime-owner/original-compiler.log", "runtime/runtime-owner/original-compiler-join.json",
    "runtime/results/native.log", "runtime/results/test-join.json", "runtime/results/holder-join.json",
    "runtime/results/compact-first-two.cpu.pprof",
    "runtime/results/pq-native.log", "runtime/results/pq-test-join.json",
    "runtime/results/pq-inputs.json", "runtime/results/pq-tools.json", "runtime/results/compact-pq.json",
    "runtime/results/compact-cases.jsonl", "runtime/results/compact-complete.json",
    "runtime/results/compact-complete-ss.json", "runtime/results/compact-complete-ss-only.json",
    "runtime/results/compact-complete-hy2.json", "runtime/results/compact-complete-hy2-retained.json",
    "runtime/results/namespace-result.json",
} | {"peer/" + name for name in PEER_METADATA}

def compile_commands(plan):
    common = ["-p=1", "-mod=readonly", "-trimpath", "-buildvcs=false",
              "-tags=" + TAGS, "-ldflags=-s -w -checklinkname=0"]
    return [
        [plan["go_executable"], "test", "-c", "-vet=off", *common,
         "-o", str(Path(plan["work"]) / "native-append.test"), "./experimental/libbox/routervpn/qualificationagent"],
        [plan["go_executable"], "build", *common,
         "-o", str(Path(plan["work"]) / "native-worker"), "./cmd/sing-box"],
    ]

def verify_payload(output, commit, owner):
    raw = {name: read_file(output / name)[0] for name in NATIVE_FILES}
    source_map, tree = decode(raw["source-map.json"]), decode(raw["source-tree.json"])
    verify_source_records(source_map, tree, commit)
    require(sha(raw["adapter-source.py"]) == source_map[ADAPTER_PATH]
            and sha(raw["owner-helper.py"]) == source_map[OWNER_PATH]
            and sha(raw["preparer-source.py"]) == source_map[PREPARER_PATH]
            and sha(read_file(__file__)[0]) == source_map[ADAPTER_PATH],
            "Qualification helper/preparer is not the exact source")
    peer_raw = {name: raw["peer/" + name] for name in PEER_METADATA}
    peer_index, peer_plan, _, _ = peer_records(owner, peer_raw, raw["source-map.json"], raw["source-tree.json"], commit)
    ci = peer_plan["ci"]
    require(ci.get("source_commit") == commit and ci.get("workflow_sha") == commit
            and ci.get("target") == "linux/amd64" and ci.get("job_key") == "native-runtimes",
            "Original Linux native job identity differs")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        require(os.environ.get("GITHUB_SHA") == commit and os.environ.get("GITHUB_REPOSITORY") == ci["repository"]
                and os.environ.get("GITHUB_RUN_ID") == str(ci["run_id"])
                and os.environ.get("GITHUB_RUN_ATTEMPT") == str(ci["run_attempt"]),
                "Artifact is not from this exact original workflow run")
    plan_raw, join_raw = raw["compile/plan.json"], raw["compile/original-compiler-join.json"]
    plan, joined = decode(plan_raw), decode(join_raw)
    require(plan.get("purpose") == "native-prefix-qualification-compile"
            and plan.get("source_head") == commit and plan.get("source_tree") == tree["source_tree"]
            and plan.get("ci") == ci and plan.get("cases") == list(CASES)
            and plan.get("driver_sha256") == source_map[ADAPTER_PATH]
            and plan.get("owner_sha256") == source_map[OWNER_PATH]
            and plan.get("preparer_sha256") == source_map[PREPARER_PATH]
            and plan.get("peer_index_sha256") == sha(peer_raw["package-index.json"])
            and plan.get("environment_limits") == NATIVE_LIMITS
            and (plan.get("compiler_budget_seconds"), plan.get("root_budget_seconds"),
                 plan.get("termination_grace_seconds")) == (900, 930, 15),
            "Fixed native compiler identity or budgets differ")
    validate_join(owner, joined, plan_raw, source_map[ADAPTER_PATH], raw["compile/original-compiler.log"])
    start = decode(raw["compile/original-compiler-start.json"])
    require(start.get("original_pid") == joined["original_pid"] and start.get("identity") == joined["identity"]
            and start.get("phase_id") == joined["phase_id"] and start.get("plan_sha256") == sha(plan_raw)
            and start.get("driver_sha256") == source_map[ADAPTER_PATH]
            and start.get("argv", [])[1:] == ["-B", str(Path(plan["repo"]) / ADAPTER_PATH),
                                             str(Path(plan["stage"]) / "plan.json"), sha(plan_raw)],
            "Actual native compile start differs")
    compiler = decode(raw["compile/compiler-result.json"])
    preparation = decode(raw["compile/preparation.json"])
    projection = sha(raw["compile/projection.json"])
    projection_record = decode(raw["compile/projection.json"])
    current_repo = Path(__file__).resolve().parents[1]
    preparer = load_module(current_repo / PREPARER_PATH, source_map[PREPARER_PATH],
                          "routervpn_readonly_prefix_projection")
    preparer.validate_projection(projection_record, commit, repo=current_repo)
    native_pq = decode(raw["compile/native-pq-input.json"])
    require(native_pq == plan.get("native_pq"), "Original native PQ admission changed")
    verify_native_pq_record(native_pq, current_repo, source_map)
    require(plan.get("pq_awg") == pq_generated_presets(current_repo, source_map),
            "Verified PQ/MAX presets are not from the original generated source")
    native_link = {"admission_sha256": sha(raw["compile/native-pq-input.json"]),
                   "factory_sources": decode(native_pq["capture_json"])["factory_sources"],
                   "archive": {"sha256": decode(native_pq["library_json"])["sha256"],
                               "bytes": decode(native_pq["library_json"])["size"]},
                   "environment": native_pq_environment(native_pq)}
    require(projection_record.get("native_pq_link") == native_link
            and compiler.get("native_pq_link") == native_link,
            "Original native PQ compilation is not bound to the captured static archive")
    require(projection_record.get("complete_case_contract") == COMPLETE_CASE_CONTRACT
            and projection_record.get("complete_ss_case_contract") == COMPLETE_SS_CASE_CONTRACT
            and projection_record.get("complete_ss_only_case_contract") == COMPLETE_SS_ONLY_CASE_CONTRACT
            and projection_record.get("complete_hy2_case_contract") == COMPLETE_HY2_CASE_CONTRACT
            and projection_record.get("complete_hy2_retained_case_contract") == COMPLETE_HY2_RETAINED_CASE_CONTRACT,
            "The verified projection lacks the fixed complete Local contracts")
    require(compiler.get("purpose") == "native-prefix-qualification-compile"
            and compiler.get("status") == "passed" and compiler.get("runtime_qualified") is False
            and compiler.get("original_root_join_required") is True
            and compiler.get("source_head") == commit and compiler.get("source_tree") == tree["source_tree"]
            and compiler.get("plan_sha256") == sha(plan_raw)
            and compiler.get("projection_sha256") == projection
            and compiler.get("preparation_sha256") == sha(raw["compile/preparation.json"])
            and compiler.get("commands") == [{"argv": argv, "returncode": 0} for argv in compile_commands(plan)]
            and compiler.get("environment_limits") == NATIVE_LIMITS
            and compiler.get("native_source_unchanged") is True
            and compiler.get("native_source_map_sha256") == sha((json.dumps(
                projection_record["native_source_files"], sort_keys=True, separators=(",", ":")) + "\n").encode())
            and 0 <= compiler.get("elapsed_seconds", -1) <= 900
            and preparation.get("manifest_sha256") == projection
            and preparation.get("source_head") == commit and preparation.get("source_tree") == tree["source_tree"]
            and preparation.get("cases") == list(CASES), "Actual native compilation/projection is incomplete")
    for master_name, record in (("compile/owner.json", joined),):
        master = decode(raw[master_name])
        require(master.get("current_heavy_lease") is None and
                any(row.get("original_pid") == record["original_pid"] and
                    row.get("receipt_sha256") == sha(join_raw) for row in master.get("completed_original_processes", [])),
                "Original native compilation lease remains owned")
    handoff = decode(raw["runtime-handoff.json"])
    root_plan_raw, root_copy_raw = raw["runtime/runtime-plan.json"], raw["runtime/root-copy.json"]
    root_plan, copied = decode(root_plan_raw), decode(root_copy_raw)
    require(handoff.get("source_head") == commit and handoff.get("source_tree") == tree["source_tree"]
            and handoff.get("projection_sha256") == projection and handoff.get("compiler_join_sha256") == sha(join_raw)
            and handoff.get("cases") == list(CASES)
            and root_plan.get("purpose") == "native-prefix-qualification-runtime-owner"
            and root_plan.get("source_head") == commit and root_plan.get("source_tree") == tree["source_tree"]
            and root_plan.get("projection_sha256") == projection and root_plan.get("cases") == list(CASES)
            and root_plan.get("compiler_join_sha256") == sha(join_raw)
            and root_plan.get("driver_sha256") == source_map[ADAPTER_PATH]
            and root_plan.get("owner_sha256") == source_map[OWNER_PATH]
            and (root_plan.get("runtime_budget_seconds"), root_plan.get("root_budget_seconds"),
                 root_plan.get("termination_grace_seconds")) == (4380, 4410, 15)
            and copied.get("raw_receipts_unchanged") is True
            and copied.get("actual_runtime_uid") == 0 and copied.get("caller_uid_observed") == plan["runner_uid"]
            and copied.get("handoff_sha256") == sha(raw["runtime-handoff.json"])
            and copied.get("compiler_join_sha256") == sha(join_raw)
            and root_plan.get("pq_input") == {
                "schema": 1, "source_head": commit, "projection_sha256": projection,
                "sources": source_map, "awg": plan["pq_awg"]},
            "Original privileged handoff or root-copy binding differs")
    for label in ("test", "worker"):
        binary, copy = compiler["binaries"][label], copied["binaries"][label]
        require(hexsha(binary.get("sha256")) and type(binary.get("bytes")) is int and binary["bytes"] > 0
                and binary["original_ci_identity"]["st_uid"] == plan["runner_uid"]
                and binary["original_ci_identity"]["st_nlink"] == 1
                and copy.get("original_ci_identity") == binary["original_ci_identity"]
                and copy.get("original_ci_path") == binary["path"]
                and copy.get("sha256") == binary["sha256"] and copy.get("bytes") == binary["bytes"]
                and copy["root_copy_identity"]["st_uid"] == 0 and copy["root_copy_identity"]["st_nlink"] == 1
                and stat.S_IMODE(copy["root_copy_identity"]["st_mode"]) == 0o555
                and root_plan[label + "_binary"] == {"path": copy["path"], "sha256": copy["sha256"]},
                "Actual compiled image/root-copy identity differs")
    require(set(copied.get("pq_binaries", {})) == set(root_plan.get("pq_binaries", {}))
            == {"awg", "xray", "rosenpass"}, "Original PQ reference root copies are incomplete")
    for label, copy in copied["pq_binaries"].items():
        original = peer_index["binaries"][label]
        require(copy.get("member") == original["member"]
                and copy.get("original_ci_identity") == original["delivered_ci_identity"]
                and copy.get("original_ci_path") == str(Path(plan["peer_output"]) / original["member"])
                and {"bytes": copy.get("bytes"), "sha256": copy.get("sha256")} == peer_index["files"][original["member"]]
                and copy["original_ci_identity"]["st_uid"] == plan["runner_uid"]
                and copy["root_copy_identity"]["st_uid"] == 0 and copy["root_copy_identity"]["st_nlink"] == 1
                and stat.S_ISREG(copy["root_copy_identity"]["st_mode"])
                and stat.S_IMODE(copy["root_copy_identity"]["st_mode"]) == 0o555
                and root_plan["pq_binaries"][label] == {key: copy[key] for key in ("path", "sha256", "bytes")},
                "Original reference executable/root-copy identity differs")
    expected_copies = {"source-map.json", "source-tree.json", "runtime-handoff.json",
                       "compile/plan.json", "compile/preparation.json", "compile/projection.json", "compile/native-pq-input.json",
                       "compile/compiler-result.json", "compile/owner.json",
                       "compile/original-compiler-start.json", "compile/original-compiler.log",
                       "compile/original-compiler-join.json"} | {"peer/" + name for name in PEER_METADATA}
    require(set(copied.get("files", {})) == expected_copies, "Root copy omitted an original input receipt")
    for name, row in copied.get("files", {}).items():
        require(name in raw and row.get("sha256") == sha(raw[name])
                and row["original_ci_identity"]["st_uid"] == plan["runner_uid"]
                and row["root_copy_identity"]["st_uid"] == 0,
                "An original compiler/source receipt was changed in the root copy")
    runtime_join_raw = raw["runtime/runtime-owner/original-compiler-join.json"]
    runtime_join = decode(runtime_join_raw)
    validate_join(owner, runtime_join, root_plan_raw, source_map[ADAPTER_PATH],
                  raw["runtime/runtime-owner/original-compiler.log"])
    runtime_start = decode(raw["runtime/runtime-owner/original-compiler-start.json"])
    require(runtime_start.get("original_pid") == runtime_join["original_pid"]
            and runtime_start.get("identity") == runtime_join["identity"]
            and runtime_start.get("phase_id") == runtime_join["phase_id"]
            and runtime_start.get("plan_sha256") == sha(root_plan_raw)
            and runtime_start.get("argv", [])[1:] == ["-B", str(Path(root_plan["private_root"]) / "adapter.py"),
                str(Path(root_plan["private_root"]) / "runtime-plan.json"), sha(root_plan_raw)],
            "Actual original privileged runtime start differs")
    root_master = decode(raw["runtime/runtime-owner/owner.json"])
    require(root_master.get("current_heavy_lease") is None and
            any(row.get("original_pid") == runtime_join["original_pid"] and
                row.get("receipt_sha256") == sha(runtime_join_raw)
                for row in root_master.get("completed_original_processes", [])),
            "Actual root runtime lease was not released")
    ns = decode(raw["runtime/results/namespace-result.json"])
    runtime = decode(raw["runtime/runtime-result.json"])
    require(ns.get("passed") is True and ns.get("cleanup_errors") == [] and ns.get("failure") is None
            and ns.get("source_head") == commit and ns.get("projection_sha256") == projection
            and ns.get("original_topology") == ns.get("compact_final_topology")
            and pq_topology_equal(ns["original_topology"], ns["final_topology"])
            and all(ns.get(key) is True for key in
                    ("measurements_passed", "private_run_isolated", "private_mounts_restored", "owned_firewall_removed",
                     "owned_veth_removed", "peer_namespace_fd_closed", "pq_alias_removed", "pq_alias_restored"))
            and runtime.get("passed") is True and runtime.get("runtime_qualified") is True
            and runtime.get("source_head") == commit and runtime.get("source_tree") == tree["source_tree"]
            and runtime.get("projection_sha256") == projection
            and runtime.get("compiler_join_sha256") == sha(join_raw)
            and runtime.get("root_copy_sha256") == sha(root_copy_raw)
            and runtime.get("runtime_plan_sha256") == sha(root_plan_raw)
            and runtime.get("original_root_join_sha256") == sha(runtime_join_raw)
            and runtime.get("namespace_result_sha256") == sha(raw["runtime/results/namespace-result.json"])
            and runtime.get("namespace_users") == [] and runtime.get("original_supervisor_namespace_unchanged") is True,
            "Original runtime, namespace or cleanup proof is incomplete")
    ids = [ns["client_network_namespace"], ns["peer_network_namespace"]]
    require(ids[0] != ids[1] and all(value not in (ns["original_network_namespace"], ns["host_network_namespace"]) for value in ids)
            and ns["client_mount_namespace"] not in (ns["original_mount_namespace"], ns["host_mount_namespace"]),
            "Actual isolated namespace identities differ")
    for name in ("test", "pq-test", "holder"):
        require(successful_child(decode(raw["runtime/results/" + name + "-join.json"])),
                "An original runtime child did not join cleanly")
    for key in ("compact_children_joined", "pq_children_joined"):
        closure = ns.get(key, {})
        require(closure.get("original_runtime_pid") == runtime_join["original_pid"]
                and closure.get("original_runtime_identity") == runtime_join["identity"]
                and closure.get("original_holder_pid") == decode(raw["runtime/results/holder-join.json"])["original_pid"]
                and closure.get("original_holder_identity") == decode(raw["runtime/results/holder-join.json"])["identity"]
                and closure.get("remaining_group_members") == [] and closure.get("remaining_namespace_users") == [],
                "Original sequential native child/group boundary is unproved")
    pq_test = decode(raw["runtime/results/pq-test-join.json"])
    require(pq_test["argv"] == [root_plan["test_binary"]["path"],
            "-test.run=^TestNativePQQualification$", "-test.timeout=3610s", "-test.v"]
            and decode(raw["runtime/results/test-join.json"])["argv"] == [
                root_plan["test_binary"]["path"], "-test.run=^TestCompactAppend$", "-test.timeout=600s", "-test.v"],
            "Original sequential test entry or deadline differs")
    delivery = decode(raw["runtime/delivery.json"])
    admission = pq_admission(raw["runtime/results/pq-inputs.json"], raw["runtime/results/pq-tools.json"],
        delivery["files"]["results/pq-inputs.json"]["original_root_identity"],
        root_plan, ns["client_network_namespace"])
    require(admission == ns.get("pq_admission"), "Original PQ phase input identity was not preserved")
    pq = pq_phase_receipt(raw["runtime/results/compact-pq.json"], commit, projection, admission)
    require(runtime.get("pq_phase") == ns.get("pq_phase") == pq,
            "Original six-row PQ/MAX result differs across actual joins")
    _, totals = case_receipts(raw["runtime/results/compact-cases.jsonl"], commit, projection)
    require(runtime.get("totals") == ns.get("totals") == totals, "Runtime actual totals differ")
    complete = complete_receipt(raw["runtime/results/compact-complete.json"], commit, projection)
    require(runtime.get("complete_case") == ns.get("complete_case") == complete,
            "Original complete Local receipt/hash differs across runtime and namespace joins")
    complete_ss = complete_receipt(raw["runtime/results/compact-complete-ss.json"], commit, projection,
                                   COMPLETE_SS_CASE_CONTRACT)
    require(runtime.get("complete_ss_case") == ns.get("complete_ss_case") == complete_ss,
            "Original complete Shadowsocks Local receipt/hash differs across runtime and namespace joins")
    complete_ss_only = complete_receipt(raw["runtime/results/compact-complete-ss-only.json"], commit, projection,
                                        COMPLETE_SS_ONLY_CASE_CONTRACT)
    require(runtime.get("complete_ss_only_case") == ns.get("complete_ss_only_case") == complete_ss_only,
            "Original complete SS-only Local receipt/hash differs across runtime and namespace joins")
    complete_hy2 = complete_receipt(raw["runtime/results/compact-complete-hy2.json"], commit, projection,
                                    COMPLETE_HY2_CASE_CONTRACT)
    require(runtime.get("complete_hy2_case") == ns.get("complete_hy2_case") == complete_hy2,
            "Original complete HY2 final receipt/hash differs across runtime and namespace joins")
    complete_hy2_retained = complete_receipt(raw["runtime/results/compact-complete-hy2-retained.json"], commit, projection,
                                             COMPLETE_HY2_RETAINED_CASE_CONTRACT)
    require(runtime.get("complete_hy2_retained_case") == ns.get("complete_hy2_retained_case") == complete_hy2_retained,
            "Original complete retained-HY2 final receipt/hash differs across runtime and namespace joins")
    sudo = decode(raw["sudo-join.json"])
    require(sudo.get("purpose") == "native-prefix-privileged-handoff"
            and sudo.get("status") == "passed" and sudo.get("failure") is None
            and sudo.get("stdin_close_failure") is None
            and sudo.get("exit_code") == 0 and sudo.get("caller_cancellation_sent") is False
            and sudo.get("original_group_members") == []
            and all(sudo.get(key) is True for key in ("original_wait_returned", "pidfd_terminal", "pidfd_closed", "log_closed", "stdin_closed"))
            and sudo.get("handoff_sha256") == sha(raw["runtime-handoff.json"])
            and sudo.get("log_sha256") == sha(raw["sudo.log"]), "Actual original sudo handoff did not join")
    delivery = decode(raw["runtime/delivery.json"])
    delivered_names = {name.removeprefix("runtime/") for name in NATIVE_FILES
                       if name.startswith("runtime/") and name != "runtime/delivery.json"}
    require(delivery.get("raw_receipts_unchanged") is True
            and set(delivery.get("files", {})) == delivered_names, "Root runtime evidence delivery is incomplete")
    for name, row in delivery["files"].items():
        require(row.get("sha256") == sha(raw["runtime/" + name])
                and row.get("bytes") == len(raw["runtime/" + name])
                and row["original_root_identity"]["st_uid"] == 0
                and row["delivered_identity"]["st_uid"] == plan["runner_uid"],
                "Original root receipt changed during delivery")
    readback = decode(raw["peer-input-readback.json"])
    require(readback.get("before") == readback.get("after")
            and set(readback.get("before", {})) == PEER_FILES | {"package-index.json", "SHA256SUMS"}
            and {name: readback["before"][name] for name in PEER_FILES} == peer_index["files"]
            and readback["before"]["package-index.json"]["sha256"] == sha(peer_raw["package-index.json"]),
            "Original sealed peer output was changed")
    return {"schema": 1, "kind": "routervpn-native-prefix-qualification",
            "status": "passed", "runtime_qualified": True, "source_commit": commit,
            "source_tree": tree["source_tree"], "ci": ci, "projection_sha256": projection,
            "totals": totals, "complete_case": complete, "complete_ss_case": complete_ss,
            "complete_ss_only_case": complete_ss_only, "complete_hy2_case": complete_hy2,
            "complete_hy2_retained_case": complete_hy2_retained, "pq_phase": pq,
            "scope": "Fixed native prefix Server/Compare and complete Local matrix, then six actual two-epoch PQ/MAX rows in owned Linux namespaces; excludes RP-loss expiry",
            "historical_process_or_inode_claim": False,
            "identity_scope": "Actual original CI compile/root-runtime identities; artifact copies are evidence only."}

def verify_output(output, commit):
    output = Path(output)
    require(hexsha(commit, 40), "An exact source commit is required")
    index_raw, _ = read_file(output / "package-index.json")
    index = decode(index_raw)
    require(set(index.get("files", {})) == NATIVE_FILES
            and set(file_inventory(output)) == NATIVE_FILES | {"package-index.json", "SHA256SUMS"},
            "Native qualification artifact member set differs")
    actual = file_inventory(output)
    require({name: actual[name] for name in NATIVE_FILES} == index["files"]
            and read_file(output / "SHA256SUMS")[0] == checksum_bytes(index["files"], index_raw),
            "Native qualification artifact checksums differ")
    repo = Path(__file__).resolve().parents[1]
    source_map = decode(read_file(output / "source-map.json")[0])
    owner = load_module(repo / OWNER_PATH, source_map[OWNER_PATH], "routervpn_readonly_native_owner")
    expected = verify_payload(output, commit, owner)
    require({key: value for key, value in index.items() if key != "files"} == expected,
            "Native qualification acceptance index differs")
    print(json.dumps({"status": "passed", "source_commit": commit, "totals": expected["totals"],
                      "package_index_sha256": sha(index_raw)}))

def supervise(peer_output, output, native_output, pq_input):
    require(sys.dont_write_bytecode and os.geteuid() != 0, "Run the qualification adapter as the original runner with python -B")
    repo = Path(__file__).resolve().parents[1]
    owner = load_module(repo / OWNER_PATH, sha(read_file(repo / OWNER_PATH)[0]), "routervpn_native_phase_owner")
    ci = owner.ci_identity()
    require(Path(os.environ["GITHUB_WORKSPACE"]).resolve() == repo, "Actual qualification checkout differs")
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve()
    peer_output, output = Path(peer_output), Path(output)
    require(peer_output.parent.resolve() == runner_temp
            and peer_output.name == "routervpn-independent-vpn-peers-" + ci["source_commit"]
            and output.parent.resolve() == runner_temp
            and output.name == "routervpn-native-prefix-qualification-" + ci["source_commit"]
            and not output.exists() and not output.is_symlink(), "A fresh exact-current qualification output is required")
    output.mkdir(mode=0o700)
    stage = output / "compile"
    stage.mkdir(mode=0o700)
    (output / "peer").mkdir(mode=0o700)
    (output / "runtime").mkdir(mode=0o700)
    try:
        peer = peer_input(owner, peer_output, ci["source_commit"], ci)
        private_repo, peer_work = Path(peer["plan"]["repo"]), Path(peer["plan"]["work"])
        require(read_file(private_repo / ADAPTER_PATH)[0] == read_file(__file__)[0],
                "Current qualification adapter differs from the actual captured source")
        native_pq = native_pq_input(private_repo, native_output, pq_input, peer["source_map"])
        env = native_env(owner, peer["plan"], ci["source_commit"], peer["tree"]["source_tree"], native_pq)
        actual = owner.tracked_source(repo, ci, env)
        require(actual == {key: value for key, value in peer["tree"].items() if key != "private_source_path"},
                "Current checkout differs from the original peer source")
        write_bytes(output / "source-map.json", peer["map_raw"])
        write_bytes(output / "source-tree.json", peer["tree_raw"])
        for name, path in (("adapter-source.py", ADAPTER_PATH), ("owner-helper.py", OWNER_PATH),
                           ("preparer-source.py", PREPARER_PATH)):
            value = read_file(private_repo / path)[0]
            require(sha(value) == peer["source_map"][path], "Current qualification input differs")
            write_bytes(output / name, value)
        for name, value in peer["raw"].items():
            target = output / "peer" / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            write_bytes(target, value)
        work = peer_work.parent / "native-prefix-qualification"
        plan = {
            "schema": 1, "purpose": "native-prefix-qualification-compile",
            "inherited_owner_implementation_kind": "new-independent-peer-compilation",
            "source_head": ci["source_commit"], "source_tree": peer["tree"]["source_tree"],
            "ci": ci, "runner_uid": os.geteuid(), "repo": str(private_repo),
            "core": str(peer_work / "core"), "work": str(work), "stage": str(stage),
            "master": str(stage / "owner.json"), "peer_output": str(peer_output),
            "peer_index_sha256": sha(peer["raw"]["package-index.json"]),
            "driver_sha256": peer["source_map"][ADAPTER_PATH], "owner_sha256": peer["source_map"][OWNER_PATH],
            "preparer_sha256": peer["source_map"][PREPARER_PATH],
            "go_executable": peer["plan"]["go_executable"],
            "go_executable_sha256": peer["plan"]["go_executable_sha256"],
            "go_root": peer["plan"]["go_root"], "cache_paths": peer["plan"]["cache_paths"],
            "environment_limits": NATIVE_LIMITS, "cases": list(CASES), "native_pq": native_pq,
            "pq_awg": pq_generated_presets(private_repo, peer["source_map"]),
            "compiler_budget_seconds": 900, "root_budget_seconds": 930, "termination_grace_seconds": 15,
        }
        plan_path = stage / "plan.json"
        create_master(Path(plan["master"]), plan["purpose"])
        write_json(plan_path, plan)
        owned_phase(owner, plan_path, private_repo / ADAPTER_PATH, env)
        compiler = decode(read_file(stage / "compiler-result.json")[0])
        handoff = {
            "schema": 1, "purpose": "native-prefix-qualification-runtime",
            "source_head": ci["source_commit"], "source_tree": peer["tree"]["source_tree"],
            "projection_sha256": compiler["projection_sha256"], "cases": list(CASES),
            "output_dir": str(output / "runtime"),
            "compiler_join_sha256": sha(read_file(stage / "original-compiler-join.json")[0]),
            "test_binary": {key: compiler["binaries"]["test"][key] for key in ("path", "sha256")},
            "worker_binary": {key: compiler["binaries"]["worker"][key] for key in ("path", "sha256")},
        }
        sudo_runtime(output, handoff, owner, private_repo / ADAPTER_PATH)
        owner.check_source(private_repo, peer["source_map"], peer["tree"])
        require(owner.tracked_source(repo, ci, env) == actual and owner.ci_identity() == ci,
                "Current source or workflow changed during qualification")
        after = file_inventory(peer_output)
        require(after == peer["inventory"], "Original sealed peer output was modified")
        write_json(output / "peer-input-readback.json", {
            "schema": 1, "purpose": "original-peer-artifact-unchanged",
            "original_path": str(peer_output), "source_commit": ci["source_commit"],
            "before": peer["inventory"], "after": after})
        index = verify_payload(output, ci["source_commit"], owner)
        files = file_inventory(output)
        require(set(files) == NATIVE_FILES, "Unexpected qualification evidence members")
        index["files"] = files
        index_raw = (json.dumps(index, sort_keys=True, indent=2) + "\n").encode()
        write_bytes(output / "SHA256SUMS", checksum_bytes(files, index_raw))
        write_bytes(output / "package-index.json", index_raw)
        verify_output(output, ci["source_commit"])
    except BaseException as error:
        if not (output / "failure.json").exists():
            write_json(output / "failure.json", {"schema": 1, "status": "failed", "runtime_qualified": False,
                       "source_commit": ci["source_commit"], "type": type(error).__name__, "message": str(error)[:4096]})
        raise

def main():
    os.umask(0o077)
    signal.signal(signal.SIGTERM, cancelled)
    signal.signal(signal.SIGINT, cancelled)
    require(sys.dont_write_bytecode, "Invoke the qualification helper with python -B")
    if len(sys.argv) == 3 and hexsha(sys.argv[2]):
        plan = decode(read_file(sys.argv[1])[0])
        if plan.get("purpose") == "native-prefix-qualification-compile":
            compile_native(sys.argv[1], sys.argv[2])
        elif plan.get("purpose") == "native-prefix-qualification-runtime-owner":
            runtime_child(sys.argv[1], sys.argv[2])
        else:
            raise ValueError("Unrecognized fixed internal phase")
        return
    if len(sys.argv) == 4 and sys.argv[1] == "--root-runtime" and hexsha(sys.argv[3]):
        root_runtime(sys.argv[2], sys.argv[3])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer-output")
    parser.add_argument("--output")
    parser.add_argument("--native-output")
    parser.add_argument("--native-pq-input")
    parser.add_argument("--verify-output")
    parser.add_argument("--source-sha")
    request = parser.parse_args()
    if request.verify_output and request.source_sha and not any((request.peer_output, request.output,
                                                                 request.native_output, request.native_pq_input)):
        verify_output(Path(request.verify_output), request.source_sha)
    elif all((request.peer_output, request.output, request.native_output, request.native_pq_input)) and not request.verify_output and not request.source_sha:
        supervise(request.peer_output, request.output, request.native_output, request.native_pq_input)
    else:
        parser.error("Use the fixed qualification command or the read-only verification command")

if __name__ == "__main__":
    main()
