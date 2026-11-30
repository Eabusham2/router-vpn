#!/usr/bin/env python3
"""Prepare the fixed compact native prefix qualification in its owned peer core.

The caller first verifies the same-run sealed independent-peer artifact and its
original successful compiler join. This module accepts no archive, command or
alternate source path. It projects the real agent package and the fixed reviewed
templates into that disposable dependency checkout; it never starts runtime.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import re
import shlex
import stat
import subprocess
import sys

CORE = "1ac1a339cb1223e9c70eae14c44411c75033c02d"
PURPOSE = "native-prefix-qualification-projection"
AGENT_PACKAGE = "./experimental/libbox/routervpn/qualificationagent"
WORKER_PACKAGE = "./cmd/sing-box"
MONITOR_SOURCE = "mobile/desktop/sing_tun_monitor_context.go.tmpl"
TUN_MODULE = "github.com/sagernet/sing-tun"
TUN_DIRECTORY = "routervpn-desktop-tun"
MONITOR_TARGET = TUN_DIRECTORY + "/routervpn_sing_tun_monitor_context.go"
MONITOR_SHA256 = "afc175faab15da71a991fcdc85f8e6281d595bb3ed41c9d88a98826758f232c7"
SELECTOR_SHA256 = "4f9d23ed82ca20fdc806cae283845f9ee6cef2b4eb47ea3da1560ab98cc200ec"
# Retain the original same-run peer's desktop TUN owner. The relay projection
# supplies the shared policy packages; the desktop projection supplies the
# complete client Box owners and dnsmeasure in that same Go type universe.
CANONICAL = ("deploy/prepare-relay-core.py", "deploy/prepare-desktop-external.py",
             "deploy/prepare-server-node-chain.py")
CANONICAL_ENTRY = """from pathlib import Path
import importlib.util
import sys
spec = importlib.util.spec_from_file_location("routervpn_qualification_canonical", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.prepare(Path(sys.argv[2]))
"""
TUN_BINDING = {"module": TUN_MODULE, "directory": TUN_DIRECTORY,
               "replacement": {"Old": {"Path": TUN_MODULE}, "New": {"Path": "./" + TUN_DIRECTORY}},
               "selector_sha256": SELECTOR_SHA256, "monitor_sha256": MONITOR_SHA256}
NATIVE_ENV = {"GOMAXPROCS": "1", "GOGC": "40", "GOMEMLIMIT": "256MiB", "CGO_ENABLED": "1", "GOENV": "off", "GOFLAGS": "", "GOTOOLCHAIN": "local"}
TEMPLATES = {
  "mobile/qualification/compact/owner.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_native_owner_test.go",
    "sha256": "d91e51afedb31122e6a368cfb3ee8740587dce45f04104005f45f7f1c9429fbc"
  },
  "mobile/qualification/compact/agent.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_agent_test.go",
    "sha256": "06c7086080ae2efb1030d3ad7efa6e54a903bef705313412d3d08e7a2b6680df"
  },
  "mobile/qualification/compact/peers.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_peers_test.go",
    "sha256": "f8adf2584f6c9dd9e58c879348fbdee46f8ac754760ac13263e0f1c12aa859a9"
  },
  "mobile/qualification/compact/inputs.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_compact_inputs_test.go",
    "sha256": "44ed458f6dd7a17f7e070db0e80625fc023838cf137656b6d1c7991d3f2a4dba"
  },
  "mobile/qualification/compact/driver.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_compact_test.go",
    "sha256": "3ce8ca18fb27a3eb5dcf637d06f0ff9ad31b7f3dfcc5aa8d143e3dcc46813418"
  },
  "mobile/qualification/compact/capture.go.tmpl": {
    "target": "experimental/libbox/routervpn/mobilemultihop/qualification_compact_append.go",
    "sha256": "8a359edd02e64f05a1fda9d0e488ac62f687be09aaed8c2b23a5340ae132dfb3"
  },
  "mobile/qualification/compact/observer.go.tmpl": {
    "target": "experimental/libbox/routervpn/mobilemultihop/qualification_compact_observer.go",
    "sha256": "3510747157b5782b9070d55b15f5d5880c0fe83ec4597ec0260d9845f85441e5"
  },
  "mobile/qualification/compact/packet_peer.go.tmpl": {
    "target": "protocol/routervpnamnezia/qualification_peer_linux.go",
    "sha256": "28ada25022b2ab8eea9837308e220ce1b014a4d6588ef43d045008dc94361b33"
  },
  "mobile/qualification/compact/mtu_bound.go.tmpl": {
    "target": "experimental/libbox/routervpn/mobilemultihop/qualification_hysteria_packet_mtu.go",
    "sha256": "a1dc463366ee75a6626cc4de175d7248dd0d568aaea34f2ffe7cb78f08d6cce1"
  },
  "mobile/qualification/compact/original_tun.go.tmpl": {
    "target": "protocol/tun/qualification_original_tun_linux.go",
    "sha256": "32e521307e5d59fb4f15bc91bdae6e2822bedf25ffcfa51a8b9a38438983e9db"
  },
  "mobile/qualification/compact/complete_capture.go.tmpl": {
    "target": "experimental/libbox/routervpn/mobilemultihop/qualification_compact_complete.go",
    "sha256": "5004bbd47ce5681a9a9bf16fb9399cb77baa1efeb6ef30e98d3df72db466196a"
  },
  "mobile/qualification/compact/complete_owner.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_complete_owner_test.go",
    "sha256": "e89e26caf3c05f9b12a93da1d16727cb711f116ba7804b5dbf0875f7140cb252"
  },
  "mobile/qualification/compact/complete_peers.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_complete_peers_test.go",
    "sha256": "34484a51df83cd059e1a887dd83540f40e41cd51ab64f3c4cb880d81e648d8ff"
  },
  "mobile/qualification/compact/complete_driver.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_complete_test.go",
    "sha256": "492a5a0786d751b04a9cfda44abdcbbe2724f5f04cef59452f5a9fb3172be570"
  },
  "mobile/qualification/compact/max_inputs.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_max_inputs_test.go",
    "sha256": "13a2ca9a90123a5c0eab366af42d1655665f48b485eb28363e27aea0cc968f1f"
  },
  "mobile/qualification/compact/max_layers.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_max_layers_test.go",
    "sha256": "889effdb4c5c8f5f0f69d83814db60f1e7fd6b86dd08b52c93c57e19428d3cea"
  },
  "mobile/qualification/compact/max_owner.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_max_owner_test.go",
    "sha256": "fdc6db4cd81ae67f581507638a613b1a6745c52794e1694b4867cc4d18e8b790"
  },
  "mobile/qualification/compact/max_tls_inputs.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_max_tls_inputs_test.go",
    "sha256": "429de4203b0e61793086b0a870ca0fd172446e95336ef57e794f26b1a827eb1b"
  },
  "mobile/qualification/compact/pq_driver.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_pq_driver_test.go",
    "sha256": "d85dbbede0cd48cd8d663b82f73cd1113d8739e46e2005c5da835af986919a47"
  },
  "mobile/qualification/compact/pq_evidence.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_pq_evidence_test.go",
    "sha256": "c6e4bb86a9dc93dd52b5a471293c1527d4fbc09c68ebe10e951f7469a20cf7c2"
  },
  "mobile/qualification/compact/pq_tls.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_pq_tls_test.go",
    "sha256": "5a2fc72e452eaf1e1fa6c8374f6c7f20383101b3eda3d26dc4ca3f3151daf627"
  },
  "mobile/qualification/compact/pq_guard.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_pq_guard_test.go",
    "sha256": "3c5e7bb1a477ebd12c49cdfee6445ca61db4723c31705bcba4f9bca8482fe92f"
  },
  "mobile/qualification/compact/pq_observe.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_pq_observe_test.go",
    "sha256": "8e6d6f11261fb082efdc8427de4710fd0b620361214e46f07c89431e275c5a63"
  },
  "mobile/qualification/compact/pq_wg_protocol.go.tmpl": {
    "target": "protocol/wireguard/routervpn_qualification_pq_linux.go",
    "sha256": "baf48fcba16371742ae952066b5cabb6f68b2ad1b3bbe0ca41c6f2f56c85c326"
  },
  "mobile/qualification/compact/pq_wg_transport.go.tmpl": {
    "target": "transport/wireguard/routervpn_qualification_pq_linux.go",
    "sha256": "f4ce46ea8ecbb4ba1a7a1f184199e6a5559180adf29ab85f640f355bfd6d2042"
  },
  "mobile/qualification/compact/pq_readback.go.tmpl": {
    "target": "experimental/libbox/routervpn/mobilepq/qualification_pq_readback.go",
    "sha256": "2eec17b35719a37adf9b55c78a0f43a6e1b2bc984c6323e694a1311d7ccc5b8f"
  },
  "mobile/qualification/compact/pq_awg_client.go.tmpl": {
    "target": "protocol/routervpnamnezia/qualification_pq.go",
    "sha256": "8942c6be1550230364f6307b4a71f0f0302a3e44479ecc3032b794b57e296095"
  },
  "mobile/qualification/compact/pq_endpoint_observation.go.tmpl": {
    "target": "protocol/routervpnpq/qualification_endpoint_observation.go",
    "sha256": "6d3fcc830d1b270211325bcdb92a52605af3ae93cc0b4418cd959d8211db8f39"
  },
  "mobile/qualification/compact/pq_owner_observation.go.tmpl": {
    "target": "experimental/libbox/routervpn/mobilepq/qualification_owner_observation.go",
    "sha256": "b64cf229e1dbdfabd568c9af2651002c1f5c788a96859e2b6a712b94651e8f5c"
  },
  "mobile/qualification/compact/pq_wg_peer.go.tmpl": {
    "target": "protocol/routervpnamnezia/qualification_pq_wireguard_peer_linux.go",
    "sha256": "ea7288467f288debb6ede4815cc0a0ec28b3ef7d80b4b77b6740a61864f45d44"
  },
  "mobile/qualification/compact/pq_process.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_pq_process_test.go",
    "sha256": "d7efeed886e0be9e91928962d6480e0a203ca4a501b4f9b6b5604c08e5f4eaa4"
  },
  "mobile/qualification/compact/pq_rosenpass.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_pq_rosenpass_test.go",
    "sha256": "bdffd98a28a95181d3804647d4cb848913d5715e93a9af0e4a6f518f942126be"
  },
  "mobile/qualification/compact/pq_awg_peer.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_pq_awg_peer_test.go",
    "sha256": "900fac56d8a2ebd7666e79039a6f1757dc9e00e8782976e1668b175c611fc37c"
  },
  "mobile/qualification/compact/pq_phase.go.tmpl": {
    "target": "experimental/libbox/routervpn/qualificationagent/qualification_pq_phase_test.go",
    "sha256": "4f36e1eb832ca17411a92a71eeca0cb500da3e2f6937cd55fb743070d4bf23ff"
  }
}
AGENT_FILES = [
  "cmd/router-agent/admin.go",
  "cmd/router-agent/admin_forwarding_extension.go",
  "cmd/router-agent/admin_mutations.go",
  "cmd/router-agent/admin_server_control.go",
  "cmd/router-agent/benchmark.go",
  "cmd/router-agent/client_forwarding_master.go",
  "cmd/router-agent/dns_benchmark.go",
  "cmd/router-agent/main.go",
  "cmd/router-agent/mtu_probe.go",
  "cmd/router-agent/multihop_composite_compile.go",
  "cmd/router-agent/multihop_external_openvpn_compile.go",
  "cmd/router-agent/multihop_external_packet_compile.go",
  "cmd/router-agent/multihop_max_compile.go",
  "cmd/router-agent/multihop_node_chain_candidate.go",
  "cmd/router-agent/multihop_node_chain_candidate_process.go",
  "cmd/router-agent/multihop_node_chain_check.go",
  "cmd/router-agent/multihop_node_chain_compile.go",
  "cmd/router-agent/multihop_node_chain_lease.go",
  "cmd/router-agent/multihop_node_chain_prefix_candidate.go",
  "cmd/router-agent/multihop_node_chain_prefix_check.go",
  "cmd/router-agent/multihop_node_chain_prefix_compile.go",
  "cmd/router-agent/multihop_node_chain_prefix_http.go",
  "cmd/router-agent/multihop_node_chain_prefix_hysteria_candidate.go",
  "cmd/router-agent/multihop_node_chain_prefix_packet_candidate.go",
  "cmd/router-agent/multihop_node_chain_prefix_packet_keys.go",
  "cmd/router-agent/multihop_node_chain_prefix_process.go",
  "cmd/router-agent/multihop_node_chain_prefix_selection_http.go",
  "cmd/router-agent/multihop_node_chain_prefix_selection_source.go",
  "cmd/router-agent/multihop_node_chain_process.go",
  "cmd/router-agent/multihop_node_chain_response_source.go",
  "cmd/router-agent/multihop_pq_compile.go",
  "cmd/router-agent/multihop_registry.go",
  "cmd/router-agent/multihop_relay.go",
  "cmd/router-agent/multihop_relay_check.go",
  "cmd/router-agent/multihop_relay_linux.go",
  "cmd/router-agent/multihop_relay_other.go",
  "cmd/router-agent/multihop_relay_process.go",
  "cmd/router-agent/multihop_start_layer_compile.go",
  "cmd/router-agent/multihop_tor_compile.go",
  "cmd/router-agent/multihop_tor_lease.go",
  "cmd/router-agent/multihop_tor_process.go",
  "cmd/router-agent/multihop_xray_compile.go",
  "cmd/router-agent/private_state.go",
  "cmd/router-agent/relay_root.go",
  "cmd/router-agent/relay_root_linux.go",
  "cmd/router-agent/relay_root_other.go",
  "cmd/router-agent/reserved_dynamic.go"
]
IMPORTS = {
  "router-vpn/internal/awgpolicy": "github.com/sagernet/sing-box/experimental/libbox/routervpn/awgpolicy",
  "router-vpn/internal/routechoice": "github.com/sagernet/sing-box/experimental/libbox/routervpn/routechoice",
  "router-vpn/internal/multihoprelay": "github.com/sagernet/sing-box/experimental/libbox/routervpn/multihoprelay",
  "router-vpn/internal/mobilemultihop": "github.com/sagernet/sing-box/experimental/libbox/routervpn/mobilemultihop",
  "router-vpn/internal/mobilepq": "github.com/sagernet/sing-box/experimental/libbox/routervpn/mobilepq",
  "router-vpn/internal/applexray": "github.com/sagernet/sing-box/experimental/libbox/routervpn/applexray",
  "router-vpn/internal/nativesip003": "github.com/sagernet/sing-box/experimental/libbox/routervpn/nativesip003",
  "router-vpn/internal/nativecomposite": "github.com/sagernet/sing-box/experimental/libbox/routervpn/nativecomposite",
  "router-vpn/internal/nativeopenvpn": "github.com/sagernet/sing-box/experimental/libbox/routervpn/nativeopenvpn",
  "router-vpn/internal/hopmeasure": "github.com/sagernet/sing-box/experimental/libbox/routervpn/hopmeasure",
  "router-vpn/internal/dnsmeasure": "github.com/sagernet/sing-box/experimental/libbox/routervpn/dnsmeasure",
  "router-vpn/internal/mobileperf": "github.com/sagernet/sing-box/experimental/libbox/routervpn/mobileperf",
  "router-vpn/internal/mobilemtu": "github.com/sagernet/sing-box/experimental/libbox/routervpn/mobilemtu",
  "router-vpn/internal/mtuprobe": "github.com/sagernet/sing-box/experimental/libbox/routervpn/mtuprobe",
  "router-vpn/internal/common": "github.com/sagernet/sing-box/routervpn/common",
  "router-vpn/internal/mobiletor": "github.com/sagernet/sing-box/routervpn/mobiletor"
}
HOOKS = [
  {
    "source": "cmd/router-agent/multihop_node_chain_prefix_process.go",
    "target": "experimental/libbox/routervpn/qualificationagent/multihop_node_chain_prefix_process.go",
    "before_sha256": "d11d74561e2f070bbdfed9e9f9a6a4e4b50da99f61ad42a01179824c68a1adeb",
    "after_sha256": "59f26e1a9dddf69e3a485e6781cf538a282d97eff26c9c29cc58e2522725261d",
    "edits": [
      {
        "before": "\tp := newRelayNodeChainPrefixProcess(capture, dir)\n",
        "after": "\tp := newRelayNodeChainPrefixProcess(capture, dir)\n\tqualificationCompactObservePrefixPolicy(p, policy)\n"
      },
      {
        "before": "\tcommand.Stderr = io.Discard\n",
        "after": "\tcommand.Stderr = qualificationCompactProcessLog(p)\n"
      }
    ]
  },
  {
    "source": "mobile/server_chain/prefix_command.go.tmpl",
    "target": "cmd/sing-box/routervpn_server_chain_prefix_command.go",
    "before_sha256": "4925f95c3d41c078b8ec53ce632adfea80c10da898936fd329cf4325f4714a42",
    "after_sha256": "64d978ce4590e2fdcbddb79177bebd3cafda50d7d2c21873755eb6085913bf87",
    "edits": [
      {
        "before": "\towner, constructionErr := routerVPNNewServerPrefix(ctx, root, directory, capture)\n",
        "after": "\t_ = mobilemultihop.QualificationCompactNativeBegin()\n\towner, constructionErr := routerVPNNewServerPrefix(ctx, root, directory, capture)\n"
      },
      {
        "before": "\t\t\tif failure == nil {\n\t\t\t\t_ = encoder.Encode(multihoprelay.NodeChainPrefixIPCResponse{Schema: 1, Operation: \"closed\", Nonce: capture.OwnerID, CaptureSHA256: digest, OK: true})\n",
        "after": "\t\t\tif failure == nil {\n\t\t\t\tmobilemultihop.QualificationCompactNativeReport(os.Stderr, digest)\n\t\t\t\t_ = encoder.Encode(multihoprelay.NodeChainPrefixIPCResponse{Schema: 1, Operation: \"closed\", Nonce: capture.OwnerID, CaptureSHA256: digest, OK: true})\n"
      }
    ]
  },
  {
    "source": "mobile/chain/candidate_response_cipher.go.tmpl",
    "target": "experimental/libbox/routervpn/mobilemultihop/routervpn_candidate_response_cipher.go",
    "before_sha256": "bb41492456ee8fca66118cb9e625699b51831da19b72eaabc9ad71d669b4ba48",
    "after_sha256": "08bdd55e2ff47222dbee9b45ec4e3034f4242173504d12a38e4694023c0a8b46",
    "edits": [
      {
        "before": "\tdialer := &candidatePacketDialer{request: request, endpoint: endpoint, ctx: owned}\n",
        "after": "\tdialer := &candidatePacketDialer{request: request, endpoint: endpoint, ctx: owned}\n\tqualificationObserveConnectedHysteriaOwner(request, dialer)\n"
      },
      {
        "before": "\t})\n\tif err != nil {\n\t\tcancel()\n\t\treturn nil, errCandidateHysteria2\n\t}\n\tvar closeOnce sync.Once\n",
        "after": "\t})\n\tqualificationObserveConnectedHysteriaClient(dialer, client, err)\n\tif err != nil {\n\t\tcancel()\n\t\treturn nil, errCandidateHysteria2\n\t}\n\tvar closeOnce sync.Once\n"
      },
      {
        "before": "\tstream, err := client.DialConn(ctx, M.ParseSocksaddr(destination))\n",
        "after": "\tstream, err := client.DialConn(ctx, M.ParseSocksaddr(destination))\n\tqualificationObserveConnectedHysteriaStream(dialer, client, destination, stream, err)\n"
      },
      {
        "before": "\t\t\tcloseErr = errors.Join(closeErr, dialer.join())\n",
        "after": "\t\t\tcloseErr = errors.Join(closeErr, dialer.join())\n\t\t\tqualificationObserveConnectedHysteriaClose(dialer, client, closeErr)\n"
      },
      {
        "before": "\towner := &nativePacketCandidate{request: r, dialer: dialer, cancel: cancel}\n",
        "after": "\towner := &nativePacketCandidate{request: r, dialer: dialer, cancel: cancel}\n\tqualificationPacketObserveConstructed(owner)\n"
      },
      {
        "before": "\tobserved := r.nativePacketCurrent(ctx)\n\tif err != nil || owner.device == nil",
        "after": "\tqualificationPacketObserveFactory(owner, err)\n\tobserved := r.nativePacketCurrent(ctx)\n\tif err != nil || owner.device == nil"
      },
      {
        "before": "\t\tif closeErr := owner.Close(); closeErr != nil {\n\t\t\treturn owner, errors.Join(failure, closeErr)\n\t\t}\n\t\treturn nil, failure\n\t}\n\treturn owner, nil",
        "after": "\t\tif closeErr := owner.Close(); closeErr != nil {\n\t\t\tqualificationPacketObserveReturned(owner, true, errors.Join(failure, closeErr))\n\t\t\treturn owner, errors.Join(failure, closeErr)\n\t\t}\n\t\tqualificationPacketObserveReturned(owner, false, failure)\n\t\treturn nil, failure\n\t}\n\tqualificationPacketObserveReturned(owner, true, nil)\n\treturn owner, nil"
      },
      {
        "before": "\tconn, err := e.device.DialContext(ctx, \"tcp\", destination)\n\tobserved := r.nativePacketCurrent(ctx)",
        "after": "\tconn, err := e.device.DialContext(ctx, \"tcp\", destination)\n\tqualificationPacketObserveStream(e, \"ordinary-private\", address, conn, err)\n\tobserved := r.nativePacketCurrent(ctx)"
      },
      {
        "before": "\tconn, err := e.device.DialContext(ctx, \"tcp\", destination)\n\treturn conn, errors.Join(err, e.request.nativePacketCurrent(ctx), ctx.Err())",
        "after": "\tconn, err := e.device.DialContext(ctx, \"tcp\", destination)\n\tqualificationPacketObserveStream(e, \"append-private\", address, conn, err)\n\treturn conn, errors.Join(err, e.request.nativePacketCurrent(ctx), ctx.Err())"
      },
      {
        "before": "\tconn, err := e.device.DialContext(ctx, \"tcp\", destination)\n\t// The original trial/front owner",
        "after": "\tconn, err := e.device.DialContext(ctx, \"tcp\", destination)\n\tqualificationPacketObserveStream(e, \"append-public\", address, conn, err)\n\t// The original trial/front owner"
      },
      {
        "before": "func (e *nativePacketCandidate) Close() error {\n",
        "after": "func (e *nativePacketCandidate) Close() error {\n\tqualificationPacketObserveCloseBegin(e)\n\tdefer func() { qualificationPacketObserveCloseReturn(e, e.closeErr) }()\n"
      },
      {
        "before": " e := &nativeAppendHysteriaCandidate{request: request, dialer: dialer, ctx: owned, cancel: cancel}\n",
        "after": " e := &nativeAppendHysteriaCandidate{request: request, dialer: dialer, ctx: owned, cancel: cancel}\n qualificationObserveHysteriaOwner(e)\n"
      },
      {
        "before": " if err != nil || e.client == nil || request.nativePacketCurrent(ctx) != nil || ctx.Err() != nil { return e, errCandidateHysteria2 }\n",
        "after": " qualificationObserveHysteriaClient(e, err)\n if err != nil || e.client == nil || request.nativePacketCurrent(ctx) != nil || ctx.Err() != nil { return e, errCandidateHysteria2 }\n"
      },
      {
        "before": " raw, err := e.client.DialConn(ctx, destination)\n",
        "after": " raw, err := e.client.DialConn(ctx, destination)\n qualificationObserveHysteriaStream(e, address, raw, err)\n"
      },
      {
        "before": "  e.closeErr = errors.Join(e.closeErr, e.dialer.join())\n",
        "after": "  e.closeErr = errors.Join(e.closeErr, e.dialer.join())\n  qualificationObserveHysteriaClose(e)\n"
      },
      {
        "before": "\td.sockets = append(d.sockets, socket)\n\tclosing := d.closing\n\td.mu.Unlock()\n",
        "after": "\td.sockets = append(d.sockets, socket)\n\tclosing := d.closing\n\td.mu.Unlock()\n\tqualificationObserveNativeMessageSocket(d, socket)\n"
      },
      {
        "before": "\treturn s.Conn.Read(p)\n",
        "after": "\tn, err := s.Conn.Read(p)\n\tqualificationObserveNativeMessageReturn(s, false, len(p), n, err)\n\treturn n, err\n"
      },
      {
        "before": "\treturn s.Conn.Write(p)\n",
        "after": "\tn, err := s.Conn.Write(p)\n\tqualificationObserveNativeMessageReturn(s, true, len(p), n, err)\n\treturn n, err\n"
      },
      {
        "before": "\t\ts.io.Wait()\n\t\tif common.SocketClosedOnly(s.err, false) {\n\t\t\ts.err = nil\n\t\t}\n\t})\n\treturn s.err\n",
        "after": "\t\ts.io.Wait()\n\t\tif common.SocketClosedOnly(s.err, false) {\n\t\t\ts.err = nil\n\t\t}\n\t})\n\tqualificationObserveNativeMessageClosed(s, s.err)\n\treturn s.err\n"
      },
      {
        "before": "\t\tfailure = errors.Join(failure, socket.Close())\n\t}\n\treturn failure\n}\n\n// The private client sees",
        "after": "\t\tfailure = errors.Join(failure, socket.Close())\n\t}\n\tqualificationObserveNativeMessageDialerJoined(d, failure)\n\treturn failure\n}\n\n// The private client sees"
      }
    ]
  },
  {
    "source": "internal/mobilemultihop/node_chain_candidate_response.go",
    "target": "experimental/libbox/routervpn/mobilemultihop/node_chain_candidate_response.go",
    "before_sha256": "3512a14cbed2b9b22ec4bb127b315f39f268085a5e049c36a805865774616fa9",
    "after_sha256": "5e837d2b2c8013ea7c1000b6ff595111633746aec8dd487ba7f11d94d3f89df5",
    "edits": [
      {
        "before": "func (s candidateResponseSource) exchange(ctx context.Context, engine hopmeasure.CandidateEngine, tag string, complete func() error) error {\n",
        "after": "func (s candidateResponseSource) exchange(ctx context.Context, engine hopmeasure.CandidateEngine, tag string, complete func() error) (failure error) {\n\tobservation := qualificationObserveSSBegin(engine, s, tag)\n\tdefer func() { qualificationObserveSSEnd(observation, failure) }()\n"
      },
      {
        "before": "\tif err != nil || conn == nil {\n\t\t_ = raw.Close()\n\t\treturn nil, errors.Join(err, errors.New(\"candidate cipher handshake unavailable\"))\n\t}\n\treturn conn, nil\n",
        "after": "\tif err != nil || conn == nil {\n\t\t_ = raw.Close()\n\t\treturn nil, errors.Join(err, errors.New(\"candidate cipher handshake unavailable\"))\n\t}\n\tqualificationObserveSSCipher(raw, conn, method, password, destination)\n\treturn conn, nil\n"
      }
    ]
  },
  {
    "source": "internal/mobilemultihop/node_chain_candidates.go",
    "target": "experimental/libbox/routervpn/mobilemultihop/node_chain_candidates.go",
    "before_sha256": "503b04cf09e2973d3ad9f9ef58083fe353abafb3a74ac7cfefd45ee3adff5249",
    "after_sha256": "e176945bb7f1b6cb262ee5af72b5c96709bf2601b88e1a40ff0cd5e3e0871fa1",
    "edits": [
      {
        "before": "\tconnection, err := active.dial(ctx, tag, address)\n\t_, observeErr := e.current(ctx)\n",
        "after": "\tconnection, err := active.dial(ctx, tag, address)\n\t_, observeErr := e.current(ctx)\n\tqualificationObserveSSDial(e, tag, address, connection, errors.Join(err, observeErr, ctx.Err()))\n"
      }
    ]
  },
  {
    "source": "internal/mobilemultihop/external_proof.go",
    "target": "experimental/libbox/routervpn/mobilemultihop/external_proof.go",
    "before_sha256": "0aadd1680aa88199dd77526ffa83c410d42c948034f8f852a366b0b9fd5bf28b",
    "after_sha256": "7aa63a2b956c1d2015acba510c1815a3156c2c7b54a10300c2755ba7fb2b55fa",
    "edits": [
      {
        "before": "\t\tif ctx.Err() != nil || closeErr != nil && !common.SocketClosedOnly(closeErr, true) {\n\t\t\tdata = nil\n\t\t\tfailure = errors.New(\"external proof was canceled or did not close cleanly\")\n\t\t}\n\t}()\n",
        "after": "\t\tif ctx.Err() != nil || closeErr != nil && !common.SocketClosedOnly(closeErr, true) {\n\t\t\tdata = nil\n\t\t\tfailure = errors.New(\"external proof was canceled or did not close cleanly\")\n\t\t}\n\t\tqualificationObserveSSHTTPJoined(connection, closeErr, failure)\n\t}()\n"
      }
    ]
  },
  {
    "source": "mobile/amnezia/endpoint.go.tmpl",
    "target": "protocol/routervpnamnezia/endpoint.go",
    "before_sha256": "b793c595082ea2385f559449f7864af822752afdc020094db4a39d9c4789934d",
    "after_sha256": "7b89607bf40220750afa258635cc8af657905b393768d0cd4de22f497c968218",
    "edits": [
      {
        "before": "\tbind    *peerBind\n",
        "after": "\tbind    *peerBind\n\tqualificationPQ *qualificationAWGPQ\n"
      },
      {
        "before": "\tif err := e.stack.configuredPadding(e.runtime.TransportPadding); err != nil {\n",
        "after": "\te.qualificationPQCreated(device)\n\tif err := e.stack.configuredPadding(e.runtime.TransportPadding); err != nil {\n"
      }
    ]
  },
  {
    "source": "mobile/amnezia/pq.go.tmpl",
    "target": "protocol/routervpnamnezia/pq.go",
    "before_sha256": "0797408b97936a00f4bf9b329564cc965aadcd6c4f63769cd2611e7067875d96",
    "after_sha256": "55a6934414cee53df31fa4c8746018c54fb7c85119b699a2c37366fb18cccfb9",
    "edits": [
      {
        "before": "\t\treturn nil\n\t}\n\t// Initial negotiation finishes before device creation.",
        "after": "\t\te.qualificationPQApplied(key)\n\t\treturn nil\n\t}\n\t// Initial negotiation finishes before device creation."
      },
      {
        "before": "\te.runtime.UAPI = strings.Join(result, \"\\n\")\n",
        "after": "\te.runtime.UAPI = strings.Join(result, \"\\n\")\n\te.qualificationPQStaged(key)\n"
      }
    ]
  },
  {
    "source": "mobile/pq/endpoint.go.tmpl",
    "target": "protocol/routervpnpq/endpoint.go",
    "before_sha256": "52f1d9c499588c0281f8575c7e202354e3c9a2b69d92ee36d37d958a09700966",
    "after_sha256": "e1dad730b1834e6f4a130a99d59c806301ba1f19c120786e8505ff8e8cbfcb25",
    "edits": [
      {
        "before": "\tcancel context.CancelFunc\n",
        "after": "\tcancel context.CancelFunc\n\tqualificationPeer *nativePeer\n\tqualificationMode string\n\tqualificationPQ qualificationPQSlot\n"
      },
      {
        "before": "\towner, err := mobilepq.NewPeerOwner(ctx, protocol, func(call context.Context) (net.Conn, error) {\n",
        "after": "\tpeer := &nativePeer{base}\n\towner, err := mobilepq.NewPeerOwner(ctx, protocol, func(call context.Context) (net.Conn, error) {\n"
      },
      {
        "before": "\t}, &nativePeer{base}, runtime.PeerPublic)\n",
        "after": "\t}, peer, runtime.PeerPublic)\n"
      },
      {
        "before": "base: base, flow: flow, judge: judge, owner: owner, cancel: cancel}, nil\n",
        "after": "base: base, flow: flow, judge: judge, owner: owner, cancel: cancel, qualificationPeer: peer, qualificationMode: runtime.Mode}, nil\n"
      }
    ]
  },
  {
    "source": "internal/mobilepq/controller.go",
    "target": "experimental/libbox/routervpn/mobilepq/controller.go",
    "before_sha256": "cf921a6325e303b1be86d9f991bf59ae9db837760f0a63a66d737c3fe863d3df",
    "after_sha256": "321fb40a6a4e9c282ea90aacd63045b92b87c17e43eb1e076d295ad1269d38c3",
    "edits": [
      {
        "before": " timeout time.Duration\n",
        "after": " timeout time.Duration\n qualificationPQ *QualificationPQOwner\n"
      },
      {
        "before": "  if conn!=nil{_ =conn.Close()}\n  var cleanup error\n",
        "after": "  if conn!=nil{closeErr:=conn.Close();c.qualificationPQCloseReturned(conn,closeErr)}\n  var cleanup error\n"
      }
    ]
  },
  {
    "source": "mobile/pq/wireguard_transport.go.tmpl",
    "target": "transport/wireguard/routervpn_pq.go",
    "before_sha256": "9ea2a8e39ce49590d6e05a74001a3305b9bad79c38eaa20e59691fe4a158cc28",
    "after_sha256": "073831cc378adcbb14428b38cd9af9f6e43e29d3ad2e7b239c39841f79a34d2c",
    "edits": [
      {
        "before": "\t\t\treturn errors.New(\"native WG rejected its negotiated PQ key\")\n\t\t}\n",
        "after": "\t\t\treturn errors.New(\"native WG rejected its negotiated PQ key\")\n\t\t}\n\t\te.qualificationPQApplied(e.device, encoded)\n"
      }
    ]
  },
  {
    "source": "internal/hopmeasure/measure.go",
    "target": "experimental/libbox/routervpn/hopmeasure/measure.go",
    "before_sha256": "3723db7f1f17ba27431bdb6f1f9d327ba1bcf990e4a5d91c52bda40348666014",
    "after_sha256": "56cc3da277d661acab25c7409de7fb1b1477008664b28019ae5d7c746c649886",
    "edits": [
      {
        "before": "\t\"errors\"\n\t\"io\"\n",
        "after": "\t\"errors\"\n\t\"fmt\"\n\t\"io\"\n"
      },
      {
        "before": "\t\"sync\"\n\t\"time\"\n",
        "after": "\t\"sync\"\n\t\"syscall\"\n\t\"time\"\n"
      },
      {
        "before": "\t\tif err != nil {\n\t\t\tr = Result{ID: h.ID, Role: h.Role, Kind: h.Kind, Label: h.Label, Failure: \"Routed identity, byte count, or transfer deadline failed\"}\n",
        "after": "\t\tif err != nil {\n\t\t\tqualificationPrivateMeasurementError(\"per-hop\", h.Role, err, -1)\n\t\t\tr = Result{ID: h.ID, Role: h.Role, Kind: h.Kind, Label: h.Label, Failure: \"Routed identity, byte count, or transfer deadline failed\"}\n"
      },
      {
        "before": "\tresp, err := client.Do(r)\n\tif err != nil {\n\t\tclient.CloseIdleConnections()\n",
        "after": "\tresp, err := client.Do(r)\n\tif err != nil {\n\t\tqualificationPrivateMeasurementError(\"request\", h.Role, err, -1)\n\t\tclient.CloseIdleConnections()\n"
      },
      {
        "before": "\tif resp.StatusCode != 200 || resp.Header.Get(\"Content-Encoding\") != \"\" && resp.Header.Get(\"Content-Encoding\") != \"identity\" {\n\t\tresp.Body.Close()\n",
        "after": "\tif resp.StatusCode != 200 || resp.Header.Get(\"Content-Encoding\") != \"\" && resp.Header.Get(\"Content-Encoding\") != \"identity\" {\n\t\tfmt.Printf(\"passive complete private response: upload=%t status=%d content_length=%d identity_encoding=%t\\n\", upload, resp.StatusCode, resp.ContentLength, resp.Header.Get(\"Content-Encoding\") == \"\" || resp.Header.Get(\"Content-Encoding\") == \"identity\")\n\t\tresp.Body.Close()\n"
      },
      {
        "before": "\tif err != nil || len(data) > 4096 {\n\t\treturn 0, errors.New(\"invalid hop proof size\")\n",
        "after": "\tif err != nil || len(data) > 4096 {\n\t\tqualificationPrivateMeasurementError(\"health-body\", h.Role, err, int64(len(data)))\n\t\treturn 0, errors.New(\"invalid hop proof size\")\n"
      },
      {
        "before": "\tif strictJSON(data, &value) != nil || !value.OK || value.Node != h.Proof || value.Proof != \"router-vpn-private-agent-v1\" {\n\t\treturn 0, errors.New(\"wrong hop proof\")\n",
        "after": "\tif strictJSON(data, &value) != nil || !value.OK || value.Node != h.Proof || value.Proof != \"router-vpn-private-agent-v1\" {\n\t\tfmt.Printf(\"passive complete private health proof: bytes=%d ok=%t node_match=%t proof_match=%t\\n\", len(data), value.OK, value.Node == h.Proof, value.Proof == \"router-vpn-private-agent-v1\")\n\t\treturn 0, errors.New(\"wrong hop proof\")\n"
      },
      {
        "before": "\t\tif e != nil || len(data) > 4096 || strictJSON(data, &ack) != nil || !ack.OK || ack.Direction != \"upload\" || ack.Bytes != int64(size) || ack.Proof != \"authenticated tunnel-peer private throughput sink\" {\n\t\t\terr = errors.New(\"unproved upload byte count\")\n",
        "after": "\t\tif e != nil || len(data) > 4096 || strictJSON(data, &ack) != nil || !ack.OK || ack.Direction != \"upload\" || ack.Bytes != int64(size) || ack.Proof != \"authenticated tunnel-peer private throughput sink\" {\n\t\t\tqualificationPrivateMeasurementError(\"upload-body\", h.Role, e, int64(len(data)))\n\t\t\tfmt.Printf(\"passive complete private upload proof: ok=%t direction_upload=%t bytes=%d requested=%d proof_match=%t\\n\", ack.OK, ack.Direction == \"upload\", ack.Bytes, size, ack.Proof == \"authenticated tunnel-peer private throughput sink\")\n\t\t\terr = errors.New(\"unproved upload byte count\")\n"
      },
      {
        "before": "\t\tif resp.ContentLength != int64(size) || resp.Header.Get(\"X-Routervpn-Benchmark\") != \"download-v1\" || resp.Header.Get(\"X-Routervpn-Benchmark-Bytes\") != strconv.Itoa(size) {\n\t\t\terr = errors.New(\"unproved download framing\")\n",
        "after": "\t\tif resp.ContentLength != int64(size) || resp.Header.Get(\"X-Routervpn-Benchmark\") != \"download-v1\" || resp.Header.Get(\"X-Routervpn-Benchmark-Bytes\") != strconv.Itoa(size) {\n\t\t\tfmt.Printf(\"passive complete private download framing: content_length=%d requested=%d kind_match=%t bytes_header_match=%t\\n\", resp.ContentLength, size, resp.Header.Get(\"X-Routervpn-Benchmark\") == \"download-v1\", resp.Header.Get(\"X-Routervpn-Benchmark-Bytes\") == strconv.Itoa(size))\n\t\t\terr = errors.New(\"unproved download framing\")\n"
      },
      {
        "before": "\tif err != nil {\n\t\treturn nil, errors.New(\"incomplete routed transfer\")\n",
        "after": "\tif err != nil {\n\t\tqualificationPrivateMeasurementError(\"transfer\", h.Role, err, n)\n\t\treturn nil, errors.New(\"incomplete routed transfer\")\n"
      },
      {
        "before": "// Small control/proof objects have unique keys, exact framing, and no unknown fields.\n",
        "after": "// Disposable qualification-only failure observation. This reads only the\n// original held error and fixed scalar arguments. No error text, URL, address,\n// source, token or node identity is emitted; the original return is unchanged.\nfunc qualificationPrivateMeasurementError(stage, role string, err error, count int64) {\n\troleCode := 0\n\tswitch role {\n\tcase \"entry\":\n\t\troleCode = 1\n\tcase \"intermediate\":\n\t\troleCode = 2\n\tcase \"exit\":\n\t\troleCode = 3\n\t}\n\tvar requestError *url.Error\n\trequest := errors.As(err, &requestError)\n\tcause := err\n\tif request && requestError.Err != nil {\n\t\tcause = requestError.Err\n\t}\n\tkind := \"other\"\n\tif cause == nil {\n\t\tkind = \"none\"\n\t} else {\n\t\tswitch cause.Error() {\n\t\tcase \"routed measurement request failed\":\n\t\t\tkind = \"request\"\n\t\tcase \"invalid measurement response\":\n\t\t\tkind = \"response\"\n\t\tcase \"invalid hop proof size\":\n\t\t\tkind = \"health-size\"\n\t\tcase \"wrong hop proof\":\n\t\t\tkind = \"health-proof\"\n\t\tcase \"incomplete routed transfer\":\n\t\t\tkind = \"transfer\"\n\t\tcase \"unproved upload byte count\":\n\t\t\tkind = \"upload-proof\"\n\t\tcase \"unproved download framing\":\n\t\t\tkind = \"download-framing\"\n\t\tcase \"download byte count differs\":\n\t\t\tkind = \"download-size\"\n\t\tcase \"private measurement native dial failed\":\n\t\t\tkind = \"native-dial\"\n\t\tcase \"private measurement native dial failed or retired\":\n\t\t\tkind = \"native-dial-retired\"\n\t\tcase \"private measurement transport retired\":\n\t\t\tkind = \"transport-retired\"\n\t\tcase \"private measurement native socket close failed\":\n\t\t\tkind = \"native-close\"\n\t\tcase \"ordered measurement cannot dial outside its captured node API\":\n\t\t\tkind = \"uncaptured-api\"\n\t\t}\n\t}\n\tvar networkError net.Error\n\tvar operationError *net.OpError\n\tnetwork := errors.As(err, &networkError)\n\toperation := errors.As(err, &operationError)\n\top := \"none\"\n\tif operation {\n\t\tswitch operationError.Op {\n\t\tcase \"dial\", \"read\", \"write\":\n\t\t\top = operationError.Op\n\t\tdefault:\n\t\t\top = \"other\"\n\t\t}\n\t}\n\tfmt.Printf(\"passive complete private error: stage=%s role=%d kind=%s bytes=%d present=%t deadline=%t cancelled=%t eof=%t unexpected_eof=%t closed_network=%t closed_pipe=%t stale=%t clock=%t network_error=%t network_op=%s url_error=%t timeout=%t refused=%t reset=%t net_unreachable=%t host_unreachable=%t broken_pipe=%t\\n\",\n\t\tstage, roleCode, kind, count, err != nil, errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrClosedPipe), errors.Is(err, ErrStale), errors.Is(err, errMeasurementClock), network, op, request, network && networkError.Timeout(), errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EPIPE))\n}\n\n// Small control/proof objects have unique keys, exact framing, and no unknown fields.\n"
      }
    ]
  },
  {
    "source": "internal/hopmeasure/private_transport.go",
    "target": "experimental/libbox/routervpn/hopmeasure/private_transport.go",
    "before_sha256": "e403ea33f51a731768d26a33926787c045978d28213525769eb6a250f2d117c0",
    "after_sha256": "87b694ab6de89bb4d79ef5f2904ac4f7e04f874562a0778ad68aea4d8ee5e108",
    "edits": [
      {
        "before": "\tconnection, err := t.service.engine.Dial(ctx, t.tag, address)\n\tif connection == nil {\n\t\tt.workers.Done()\n",
        "after": "\tconnection, err := t.service.engine.Dial(ctx, t.tag, address)\n\tif connection == nil {\n\t\tqualificationPrivateMeasurementError(\"native-dial\", \"\", err, -1)\n\t\tt.workers.Done()\n"
      }
    ]
  }
]
PREPARED_HOOKS = [
  {
    "source": "deploy/prepare-mobile-pq.py",
    "target": "protocol/wireguard/endpoint.go",
    "before_sha256": "edfc09de094571c6b05660f47c27fa9736b8fc0b5881d63eb1f29b29aedb75c6",
    "after_sha256": "01324027a983fdb7f2538ec1473db9bbb7dfc6e67d97326587b0d069de3a4f97",
    "after_bytes": 11826,
    "edits": [
      {
        "before": "\tclosed         bool\n",
        "after": "\tclosed         bool\n\tqualificationPQEndpoint *wireguard.Endpoint\n\tqualificationPQOwner string\n\tqualificationPQTag string\n"
      }
    ]
  },
  {
    "source": "deploy/mobile_wireguard_bind_policy.py",
    "target": "transport/wireguard/endpoint.go",
    "before_sha256": "79ad4db418d8d160227aa8d89f80d00f476b9dc073a9f31b9fba21885cb1b9b8",
    "after_sha256": "fc6eaa14c7f3a2dd7aba5feb3a1ddc8fdee1bf833c849db28854daca988e48c2",
    "after_bytes": 10570,
    "edits": [
      {
        "before": "\tpauseCallback  *list.Element[pause.Callback]\n",
        "after": "\tpauseCallback  *list.Element[pause.Callback]\n\tqualificationPQ *qualificationPQWireGuard\n"
      },
      {
        "before": "\t\treturn E.Cause(err, \"setup wireguard: \\n\", ipcConf.String())\n\t}\n\tfor _, peer := range e.peers {",
        "after": "\t\treturn E.Cause(err, \"setup wireguard: \\n\", ipcConf.String())\n\t}\n\te.qualificationPQInitial(wgDevice)\n\tfor _, peer := range e.peers {"
      }
    ]
  }
]
CASE_CONTRACT = {
  "schema": 1,
  "cases": [
    {
      "name": "packet_wg_server",
      "execution": "server",
      "prefix": [
        "wg"
      ],
      "next": [
        "wg",
        "shadowsocks"
      ]
    },
    {
      "name": "packet_wg_compare",
      "execution": "auto",
      "prefix": [
        "wg"
      ],
      "next": [
        "wg",
        "shadowsocks"
      ]
    },
    {
      "name": "packet_awg2_fast_server",
      "execution": "server",
      "prefix": [
        "wg"
      ],
      "next": [
        "awg2-fast",
        "shadowsocks"
      ]
    },
    {
      "name": "packet_awg2_fast_compare",
      "execution": "auto",
      "prefix": [
        "wg"
      ],
      "next": [
        "awg2-fast",
        "shadowsocks"
      ]
    },
    {
      "name": "packet_awg2_strong_server",
      "execution": "server",
      "prefix": [
        "wg"
      ],
      "next": [
        "awg2-strong",
        "shadowsocks"
      ]
    },
    {
      "name": "packet_awg2_strong_compare",
      "execution": "auto",
      "prefix": [
        "wg"
      ],
      "next": [
        "awg2-strong",
        "shadowsocks"
      ]
    },
    {
      "name": "retained_ss_packet_server",
      "execution": "server",
      "prefix": [
        "wg",
        "shadowsocks"
      ],
      "next": [
        "wg",
        "hysteria2"
      ]
    },
    {
      "name": "retained_ss_packet_compare",
      "execution": "auto",
      "prefix": [
        "wg",
        "shadowsocks"
      ],
      "next": [
        "wg",
        "hysteria2"
      ]
    },
    {
      "name": "mixed_hy2_ss_server",
      "execution": "server",
      "prefix": [
        "wg",
        "shadowsocks",
        "wg"
      ],
      "next": [
        "hysteria2",
        "shadowsocks"
      ]
    },
    {
      "name": "mixed_hy2_ss_compare",
      "execution": "auto",
      "prefix": [
        "wg",
        "shadowsocks",
        "wg"
      ],
      "next": [
        "hysteria2",
        "shadowsocks"
      ]
    },
    {
      "name": "mixed_hy2_hy2_server",
      "execution": "server",
      "prefix": [
        "wg",
        "shadowsocks",
        "wg"
      ],
      "next": [
        "hysteria2",
        "hysteria2"
      ]
    },
    {
      "name": "mixed_hy2_hy2_compare",
      "execution": "auto",
      "prefix": [
        "wg",
        "shadowsocks",
        "wg"
      ],
      "next": [
        "hysteria2",
        "hysteria2"
      ]
    },
    {
      "name": "retained_hy2_packet_server",
      "execution": "server",
      "prefix": [
        "wg",
        "hysteria2"
      ],
      "next": [
        "wg",
        "shadowsocks"
      ]
    },
    {
      "name": "retained_hy2_packet_compare",
      "execution": "auto",
      "prefix": [
        "wg",
        "hysteria2"
      ],
      "next": [
        "wg",
        "shadowsocks"
      ]
    },
    {
      "name": "ss_entry_server",
      "execution": "server",
      "prefix": [
        "shadowsocks",
        "shadowsocks"
      ],
      "next": [
        "hysteria2",
        "shadowsocks"
      ]
    },
    {
      "name": "ss_entry_compare",
      "execution": "auto",
      "prefix": [
        "shadowsocks"
      ],
      "next": [
        "shadowsocks",
        "hysteria2"
      ]
    },
    {
      "name": "hy2_entry_server",
      "execution": "server",
      "prefix": [
        "hysteria2"
      ],
      "next": [
        "shadowsocks",
        "hysteria2"
      ]
    },
    {
      "name": "hy2_entry_compare",
      "execution": "auto",
      "prefix": [
        "hysteria2"
      ],
      "next": [
        "hysteria2",
        "hysteria2"
      ]
    },
    {
      "name": "ss_entry_packet_server",
      "execution": "server",
      "prefix": [
        "shadowsocks",
        "shadowsocks"
      ],
      "next": [
        "wg",
        "shadowsocks"
      ]
    },
    {
      "name": "ss_entry_packet_compare",
      "execution": "auto",
      "prefix": [
        "shadowsocks"
      ],
      "next": [
        "wg",
        "hysteria2"
      ]
    },
    {
      "name": "hy2_entry_packet_server",
      "execution": "server",
      "prefix": [
        "hysteria2"
      ],
      "next": [
        "awg2-fast",
        "shadowsocks"
      ]
    },
    {
      "name": "hy2_entry_packet_compare",
      "execution": "auto",
      "prefix": [
        "hysteria2",
        "shadowsocks"
      ],
      "next": [
        "awg2-strong",
        "wg"
      ]
    },
    {
      "name": "proxy_retained_hy2_packet_server",
      "execution": "server",
      "prefix": [
        "shadowsocks",
        "hysteria2"
      ],
      "next": [
        "wg",
        "awg2-fast"
      ]
    },
    {
      "name": "proxy_retained_hy2_packet_compare",
      "execution": "auto",
      "prefix": [
        "hysteria2",
        "hysteria2"
      ],
      "next": [
        "awg2-strong",
        "hysteria2"
      ]
    }
  ],
  "case_count": 24,
  "operations": 48,
  "hmac": 2400,
  "private_probes": 72,
  "tls_probes": 72,
  "group_seconds": 600,
  "outer_group_seconds": 610,
  "grace_seconds": 15,
  "case_seconds": 300,
  "operation_seconds": 120
}


COMPLETE_CASE_CONTRACT = {
  "schema": 1,
  "case": "wg_hysteria_wg_complete_local",
  "receipt": "compact-complete.json",
  "execution": "local",
  "modes": [
    "wg",
    "hysteria2",
    "wg"
  ],
  "live_prefixes": 3,
  "idle_samples_per_prefix": 6,
  "transfer_bytes_per_prefix": 65536,
  "startup_tls_probes": {
    "1.1.1.1": 1,
    "1.0.0.1": 0
  },
  "connected_candidate": {
    "prefix_position": 1,
    "candidate_mode": "wg",
    "samples": 50
  }
}

COMPLETE_SS_CASE_CONTRACT = {
    **COMPLETE_CASE_CONTRACT,
    "case": "wg_hysteria_ss_complete_local", "receipt": "compact-complete-ss.json",
    "modes": ["wg", "hysteria2", "shadowsocks"],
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

def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _relative(name):
    value = Path(name)
    if not isinstance(name, str) or value.is_absolute() or ".." in value.parts or str(value) != name:
        raise ValueError("foreign qualification source path")
    return value


def _path(root, name):
    relative = _relative(name)
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("linked qualification source path")
    return current


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read(path, maximum=2 << 20):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or before.st_mode & 0o022 or before.st_size > maximum):
            raise ValueError("qualification source is not its owned bounded regular file")
        parts = []
        count = 0
        while True:
            part = os.read(descriptor, min(65536, maximum + 1 - count))
            if not part:
                break
            count += len(part)
            if count > maximum:
                raise ValueError("qualification source exceeds its bound")
            parts.append(part)
        if _identity(before) != _identity(os.fstat(descriptor)) or count != before.st_size:
            raise ValueError("qualification source changed during original read")
        return b"".join(parts)
    finally:
        os.close(descriptor)


def _directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("qualification needs its original absolute directory")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise ValueError("linked qualification directory")
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("qualification directory is not privately owned")
    return path


def _write_new(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    if _read(path, max(len(raw), 1)) != raw:
        raise ValueError("qualification output readback changed")


def _replace(path, before, after):
    # Only a previously read exact generated target may be replaced.
    if _read(path) != before:
        raise ValueError("qualification hook lost its original generated target")
    descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise ValueError("qualification hook target changed ownership")
        current = b""
        while len(current) <= len(before):
            part = os.read(descriptor, len(before) + 1 - len(current))
            if not part:
                break
            current += part
        if current != before or _identity(info) != _identity(os.fstat(descriptor)):
            raise ValueError("qualification hook target changed during capture")
        os.lseek(descriptor, 0, os.SEEK_SET)
        view = memoryview(after)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ValueError("short qualification source write")
            view = view[written:]
        os.ftruncate(descriptor, len(after))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    if _read(path) != after:
        raise ValueError("qualification hook output changed")


def _rewrite(raw, source=""):
    # Native policy uses the small canonical observation package; the copied
    # agent retains its distinct full common package from SERVER_TOR.
    if source.startswith("internal/"):
        raw = raw.replace(b'"router-vpn/internal/common"',
                          b'"github.com/sagernet/sing-box/experimental/libbox/routervpn/common"')
    for original, native in IMPORTS.items():
        raw = raw.replace(('"' + original + '"').encode(), ('"' + native + '"').encode())
    if b'"router-vpn/' in raw:
        raise ValueError("qualification import closure is incomplete")
    return raw


def _hook(raw, spec):
    if _digest(raw) != spec["before_sha256"]:
        raise ValueError("qualification hook predecessor changed: " + spec["source"])
    changed = raw
    for edit in spec["edits"]:
        before, after = edit["before"].encode(), edit["after"].encode()
        if changed.count(before) != 1:
            raise ValueError("qualification hook does not match exactly once")
        changed = changed.replace(before, after)
    if _digest(changed) != spec["after_sha256"]:
        raise ValueError("qualification hook output changed")
    inverse = changed
    for edit in reversed(spec["edits"]):
        before, after = edit["before"].encode(), edit["after"].encode()
        if inverse.count(after) != 1:
            raise ValueError("qualification hook inverse is ambiguous")
        inverse = inverse.replace(after, before)
    if inverse != raw:
        raise ValueError("qualification hook does not preserve original source")
    return changed


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _desktop_tun_binding(core, go):
    """Observe the original desktop owner; never replace or adopt another one."""
    directory = _directory(_path(core, TUN_DIRECTORY))
    module = json.loads(subprocess.check_output(
        [str(go), "mod", "edit", "-json"], cwd=core, text=True, timeout=30))
    replacements = [row for row in module.get("Replace", [])
                    if row.get("Old", {}).get("Path") == TUN_MODULE]
    if replacements != [TUN_BINDING["replacement"]]:
        raise ValueError("qualification lost the original desktop TUN replacement")
    effective = json.loads(subprocess.check_output(
        [str(go), "list", "-m", "-mod=readonly", "-json", TUN_MODULE],
        cwd=core, text=True, timeout=30))
    if (effective.get("Path") != TUN_MODULE
            or Path(effective.get("Dir", "")).resolve(strict=True) != directory
            or effective.get("Replace", {}).get("Path") != "./" + TUN_DIRECTORY):
        raise ValueError("qualification compiled a different TUN dependency")
    binding = {"module": effective["Path"], "directory": directory.relative_to(core).as_posix(),
               "replacement": replacements[0],
               "selector_sha256": _digest(_read(_path(core, TUN_DIRECTORY + "/flow_nat.go"))),
               "monitor_sha256": _digest(_read(_path(core, MONITOR_TARGET)))}
    if binding != TUN_BINDING:
        raise ValueError("original desktop TUN selector or monitor changed")
    return binding


def native_source_map(core):
    """Hash the actual prepared compiler tree without adopting any process."""
    core = _directory(core)
    result = {}
    for directory, directories, files in os.walk(core, followlinks=False):
        base = Path(directory)
        directories[:] = sorted(name for name in directories if name != ".git")
        for name in directories:
            if (base / name).is_symlink():
                raise ValueError("linked native source directory")
        for name in sorted(files):
            if name == ".git":
                continue
            path = base / name
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                before = os.fstat(descriptor)
                if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                        or before.st_mode & 0o022):
                    raise ValueError("native compiler input changed ownership")
                digest = hashlib.sha256()
                count = 0
                while True:
                    part = os.read(descriptor, 1 << 20)
                    if not part:
                        break
                    count += len(part)
                    digest.update(part)
                if count != before.st_size or _identity(before) != _identity(os.fstat(descriptor)):
                    raise ValueError("native compiler input changed during original read")
                result[path.relative_to(core).as_posix()] = {
                    "sha256": digest.hexdigest(), "bytes": count, "mode": stat.S_IMODE(before.st_mode)}
            finally:
                os.close(descriptor)
    if not result or "go.mod" not in result or "go.sum" not in result:
        raise ValueError("native compiler source map is incomplete")
    return result


def _native_pq_link(record, native=None, repo=None):
    """Bind the one existing worker link to the captured native archive/factory."""
    hexadecimal = re.compile(r"^[0-9a-f]{64}$")
    if (not isinstance(record, dict) or set(record) !=
            {"admission_sha256", "factory_sources", "archive", "environment"}
            or not hexadecimal.fullmatch(record.get("admission_sha256", ""))):
        raise ValueError("qualification lost its original native PQ link admission")
    archive, environment, factories = (record[name] for name in ("archive", "environment", "factory_sources"))
    try:
        link_flags = shlex.split(environment["CGO_LDFLAGS"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("qualification native PQ linker arguments differ")
    if (not isinstance(archive, dict) or set(archive) != {"sha256", "bytes"}
            or not hexadecimal.fullmatch(archive.get("sha256", ""))
            or type(archive.get("bytes")) is not int or not 0 < archive["bytes"] <= 256 << 20
            or not isinstance(environment, dict) or set(environment) !=
            {"CGO_ENABLED", "GOENV", "CC", "CXX", "AR", "CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_LDFLAGS"}
            or environment["CGO_ENABLED"] != "1" or environment["GOENV"] != "off"
            or environment["CGO_CFLAGS"] != "-O2 -g" or environment["CGO_CXXFLAGS"] != "-O2 -g"
            or environment["CGO_CPPFLAGS"] != ""
            or any(not isinstance(value, str) or "\x00" in value for value in environment.values())
            or any(not Path(environment[name]).is_absolute() or any(c.isspace() for c in environment[name])
                   for name in ("CC", "CXX", "AR"))
            or not link_flags or not link_flags[0].startswith("-L") or not Path(link_flags[0][2:]).is_absolute()
            or not isinstance(factories, dict) or len(factories) != 4):
        raise ValueError("qualification native PQ archive or compiler environment differs")
    for name, row in factories.items():
        _relative(name)
        if (not isinstance(row, dict) or set(row) != {"size", "sha256", "target", "projected_sha256"}
                or type(row.get("size")) is not int or row["size"] <= 0
                or not hexadecimal.fullmatch(row.get("sha256", ""))
                or not hexadecimal.fullmatch(row.get("projected_sha256", ""))):
            raise ValueError("qualification native PQ factory source differs")
        _relative(row["target"])
        if native is not None and native.get(row["target"], {}).get("sha256") != row["projected_sha256"]:
            raise ValueError("actual prepared native PQ factory/header changed")
    if repo is not None:
        builder = _load(Path(repo) / "deploy/build-native-runtime.py", "routervpn_compact_pq_link_builder")
        if factories != builder.qualification_pq_sources():
            raise ValueError("qualification native PQ factory differs from the current shipping projection")
    return record


def _expected_output_sources():
    result = {row["target"]: name for name, row in TEMPLATES.items()}
    result.update({AGENT_PACKAGE.removeprefix("./") + "/" + Path(name).name: name
                   for name in AGENT_FILES})
    result[MONITOR_TARGET] = MONITOR_SOURCE
    result.update({row["target"]: row["source"] for row in [*HOOKS, *PREPARED_HOOKS]})
    return result


def _expected_outputs():
    return set(_expected_output_sources())


def validate_projection(record, source_head, repo=None):
    """Read-only artifact check; the caller also verifies compiler/runtime joins."""
    hexadecimal = re.compile(r"^[0-9a-f]{64}$")
    if (not isinstance(record, dict) or record.get("schema") != 1 or record.get("purpose") != PURPOSE
            or record.get("source_head") != source_head or not re.fullmatch(r"[0-9a-f]{40}", source_head)
            or not re.fullmatch(r"[0-9a-f]{40}", record.get("source_tree", ""))
            or record.get("core_pin") != CORE or record.get("agent_package") != AGENT_PACKAGE
            or record.get("worker_package") != WORKER_PACKAGE or record.get("case_contract") != CASE_CONTRACT
            or record.get("complete_case_contract") != COMPLETE_CASE_CONTRACT
            or record.get("complete_ss_case_contract") != COMPLETE_SS_CASE_CONTRACT
            or record.get("complete_ss_only_case_contract") != COMPLETE_SS_ONLY_CASE_CONTRACT
            or record.get("complete_hy2_case_contract") != COMPLETE_HY2_CASE_CONTRACT
            or record.get("complete_hy2_retained_case_contract") != COMPLETE_HY2_RETAINED_CASE_CONTRACT
            or record.get("native_environment") != NATIVE_ENV or record.get("template_targets") != TEMPLATES
            or record.get("agent_sources") != AGENT_FILES or record.get("compiled") is not False
            or record.get("original_desktop_tun") != TUN_BINDING):
        raise ValueError("foreign qualification projection manifest")
    source_inputs = record.get("source_inputs")
    outputs = record.get("outputs")
    native = record.get("native_source_files")
    if (not isinstance(source_inputs, dict) or not isinstance(outputs, dict) or not isinstance(native, dict)
            or set(outputs) != _expected_outputs() or not native
            or record.get("native_source_map_sha256") != _digest(_canonical(native))):
        raise ValueError("incomplete qualification projection closure")
    for name, digest in source_inputs.items():
        _relative(name)
        if not isinstance(digest, str) or not hexadecimal.fullmatch(digest):
            raise ValueError("invalid qualification source digest")
        if repo is not None and _digest(_read(_path(Path(repo), name))) != digest:
            raise ValueError("qualification artifact does not bind the current production source")
    for name, spec in TEMPLATES.items():
        if source_inputs.get(name) != spec["sha256"]:
            raise ValueError("qualification template source differs")
    if source_inputs.get(MONITOR_SOURCE) != MONITOR_SHA256:
        raise ValueError("qualification bounded monitor source differs")
    for name, row in native.items():
        _relative(name)
        if (not isinstance(row, dict) or set(row) != {"sha256", "bytes", "mode"}
                or not isinstance(row["sha256"], str) or not hexadecimal.fullmatch(row["sha256"])
                or type(row["bytes"]) is not int or row["bytes"] < 0
                or type(row["mode"]) is not int or row["mode"] & 0o022):
            raise ValueError("invalid native source-map member")
    if (native.get(TUN_DIRECTORY + "/flow_nat.go", {}).get("sha256") != SELECTOR_SHA256
            or native.get(MONITOR_TARGET, {}).get("sha256") != MONITOR_SHA256):
        raise ValueError("qualification artifact lost its original desktop TUN owner")
    _native_pq_link(record.get("native_pq_link"), native, repo)
    expected_sources = _expected_output_sources()
    required_sources = set(expected_sources.values()) | set(CANONICAL) | {
        "deploy/prepare-native-prefix-qualification.py", "deploy/prepare-server-tor.py",
        "deploy/build-native-runtime.py", *record["native_pq_link"]["factory_sources"]}
    if not required_sources.issubset(source_inputs):
        raise ValueError("qualification omitted an original source dependency")
    hook_by_source = {row["source"]: row for row in HOOKS}
    prepared_by_target = {row["target"]: row for row in PREPARED_HOOKS}
    for name, row in outputs.items():
        if (not isinstance(row, dict) or set(row) != {"source", "source_sha256", "sha256", "bytes"}
                or row["source"] != expected_sources[name]
                or source_inputs.get(row["source"]) != row["source_sha256"]
                or name not in native or native[name]["sha256"] != row["sha256"]
                or native[name]["bytes"] != row["bytes"]):
            raise ValueError("qualification output is outside the captured compiler tree")
        if name in prepared_by_target:
            spec = prepared_by_target[name]
            if row["sha256"] != spec["after_sha256"] or row["bytes"] != spec["after_bytes"]:
                raise ValueError("qualification prepared source hook differs from its exact reviewed output")
        elif repo is not None:
            original = _read(_path(Path(repo), row["source"]))
            if row["source"] in hook_by_source:
                original = _hook(original, hook_by_source[row["source"]])
            projected = _rewrite(original, row["source"])
            if _digest(projected) != row["sha256"] or len(projected) != row["bytes"]:
                raise ValueError("qualification output differs from the exact current source projection")
    hooks = record.get("passive_hooks")
    if not isinstance(hooks, list) or len(hooks) != len(HOOKS):
        raise ValueError("missing original qualification hook bindings")
    for actual, spec in zip(hooks, HOOKS):
        if (actual.get("source") != spec["source"] or actual.get("target") != spec["target"]
                or actual.get("before_sha256") != spec["before_sha256"]
                or actual.get("hooked_source_sha256") != spec["after_sha256"]
                or actual.get("edits_sha256") != _digest(_canonical(spec["edits"]))
                or actual.get("inverse_exact") is not True
                or outputs[spec["target"]]["sha256"] != actual.get("target_sha256")):
            raise ValueError("qualification hooks changed the reviewed original boundary")
    prepared_hooks = record.get("prepared_hooks")
    if not isinstance(prepared_hooks, list) or len(prepared_hooks) != len(PREPARED_HOOKS):
        raise ValueError("missing original prepared PQ hooks")
    for actual, spec in zip(prepared_hooks, PREPARED_HOOKS):
        if (actual != {"source": spec["source"], "target": spec["target"],
                       "source_sha256": source_inputs.get(spec["source"]),
                       "before_sha256": spec["before_sha256"], "after_sha256": spec["after_sha256"],
                       "edits_sha256": _digest(_canonical(spec["edits"])), "inverse_exact": True}
                or outputs[spec["target"]]["sha256"] != spec["after_sha256"]):
            raise ValueError("qualification prepared PQ hook lost its original boundary")
    steps = record.get("canonical_preparers")
    if not isinstance(steps, list) or [row.get("source") for row in steps] != list(CANONICAL):
        raise ValueError("qualification did not use the canonical preparation order")
    for row in steps:
        if (row.get("exit_code") != 0 or row.get("source_sha256") != source_inputs.get(row["source"])
                or row.get("entrypoint_sha256") != _digest(CANONICAL_ENTRY.encode())
                or not hexadecimal.fullmatch(row.get("source_digest", ""))):
            raise ValueError("canonical native preparation did not complete")
    return True


def prepare(repo, core, work, native_pq_link):
    repo, core, work = _directory(repo), _directory(core), _directory(work)
    if len({repo, core, work}) != 3 or core.is_relative_to(work) or work.is_relative_to(core):
        raise ValueError("qualification needs separate original source/core/work directories")
    source_head = os.environ.get("ROUTERVPN_COMPACT_SOURCE_HEAD", "")
    source_tree = os.environ.get("ROUTERVPN_COMPACT_SOURCE_TREE", "")
    if not re.fullmatch(r"[0-9a-f]{40}", source_head) or not re.fullmatch(r"[0-9a-f]{40}", source_tree):
        raise ValueError("qualification lost its verified same-run peer source identity")
    if any(os.environ.get(name, "") != value for name, value in NATIVE_ENV.items()):
        raise ValueError("qualification native compiler environment changed")
    _native_pq_link(native_pq_link, repo=repo)
    if any(os.environ.get(name, "") != value for name, value in native_pq_link["environment"].items()):
        raise ValueError("qualification did not inherit the original native PQ link environment")
    go_root = Path(os.environ.get("GOROOT", ""))
    if not go_root.is_absolute():
        raise ValueError("qualification requires the peer helper's selected pinned GOROOT")
    if go_root.is_symlink() or go_root.resolve() != go_root:
        raise ValueError("qualification Go root changed from its captured canonical path")
    go_root_info = go_root.stat()
    if (not stat.S_ISDIR(go_root_info.st_mode) or go_root_info.st_uid not in (0, os.geteuid())
            or go_root_info.st_mode & 0o022):
        raise ValueError("qualification Go root is not the original protected toolchain")
    go = _path(go_root, "bin/go")
    if not go.is_file() or not os.access(go, os.X_OK):
        raise ValueError("qualification lost its selected Go executable")
    if Path(os.environ.get("PATH", "").split(os.pathsep)[0]) != go_root / "bin":
        raise ValueError("canonical preparers must inherit the selected pinned Go first")
    actual_pin = subprocess.check_output(["git", "-C", str(core), "rev-parse", "HEAD"],
                                         text=True, timeout=30).strip()
    if actual_pin != CORE or not _read(core / "go.mod").startswith(b"module github.com/sagernet/sing-box\n"):
        raise ValueError("qualification requires the original pinned prepared core")
    own_source = "deploy/prepare-native-prefix-qualification.py"
    if _read(repo / own_source) != _read(Path(__file__).resolve()):
        raise ValueError("qualification preparer differs from the verified peer source copy")
    actual_agent = sorted(path.relative_to(repo).as_posix() for path in (repo / "cmd/router-agent").glob("*.go")
                          if not path.name.endswith("_test.go"))
    if actual_agent != AGENT_FILES:
        raise ValueError("actual agent package closure changed")
    source_inputs = {}
    def source(name):
        raw = _read(_path(repo, name))
        digest = _digest(raw)
        if name in source_inputs and source_inputs[name] != digest:
            raise ValueError("production source changed during qualification preparation")
        source_inputs[name] = digest
        return raw
    source(own_source)
    source("deploy/build-native-runtime.py")
    for name, value in native_pq_link["factory_sources"].items():
        if _digest(source(name)) != value["sha256"]:
            raise ValueError("original native PQ factory source changed before projection")
    for spec in PREPARED_HOOKS:
        source(spec["source"])
    outputs = {}
    staged_templates = {}
    for name, spec in TEMPLATES.items():
        raw = source(name)
        if _digest(raw) != spec["sha256"]:
            raise ValueError("unreviewed compact qualification template")
        staged_templates[spec["target"]] = (name, _rewrite(raw))
    monitor = source(MONITOR_SOURCE)
    if _digest(monitor) != MONITOR_SHA256:
        raise ValueError("changed original retained TUN monitor")
    hook_sources = {row["source"]: source(row["source"]) for row in HOOKS}
    for row in HOOKS:
        _hook(hook_sources[row["source"]], row)
    # No fixture may already occupy a new projection path in the original core.
    for target in [*staged_templates, *(AGENT_PACKAGE.removeprefix("./") + "/" + Path(name).name for name in AGENT_FILES)]:
        path = _path(core, target)
        if path.exists():
            raise ValueError("qualification cannot adopt an earlier fixture projection")
    # The peer compiler's exact go.mod/go.sum binding is checked by our caller.
    # Confirm its original effective TUN owner before any canonical mutation.
    original_tun = _desktop_tun_binding(core, go)
    steps = []
    for index, name in enumerate(CANONICAL):
        raw = source(name)
        command = [sys.executable, "-B", "-c", CANONICAL_ENTRY, str(repo / name), str(core)]
        completed = subprocess.run(command, check=True, timeout=240)
        module = _load(repo / name, "routervpn_compact_canonical_" + str(index))
        for path in module.inputs():
            path = Path(path)
            if not path.is_relative_to(repo):
                raise ValueError("canonical source escaped the verified production copy")
            source(path.relative_to(repo).as_posix())
        steps.append({"source": name, "source_sha256": _digest(raw),
                      "entrypoint_sha256": _digest(CANONICAL_ENTRY.encode()),
                      "source_digest": module.digest(), "exit_code": completed.returncode})
    # SERVER_TOR's unchanged canonical projection supplies the whole common and
    # mobiletor packages; no substitute implementation is copied into the agent.
    tor = _load(repo / "deploy/prepare-server-tor.py", "routervpn_compact_server_tor")
    source("deploy/prepare-server-tor.py")
    for path in tor.inputs():
        path = Path(path)
        if not path.is_relative_to(repo):
            raise ValueError("canonical Tor source escaped the verified production copy")
        source(path.relative_to(repo).as_posix())
    tor_copies = tor.copies()
    for name, raw in tor_copies.items():
        if name.startswith(("routervpn/common/", "routervpn/mobiletor/", "routervpn/linuxprocess/", "routervpn/standardengine/")):
            if _read(_path(core, name)) != raw:
                raise ValueError("original agent dependency is not the canonical Tor projection")
    if _desktop_tun_binding(core, go) != original_tun:
        raise ValueError("canonical preparation changed the original desktop TUN owner")
    def install(name, target, raw):
        path = _path(core, target)
        _write_new(path, raw)
        outputs[target] = {"source": name, "source_sha256": source_inputs[name],
                           "sha256": _digest(raw), "bytes": len(raw)}
    hook_by_source = {row["source"]: row for row in HOOKS}
    passive_hooks = []
    for name in AGENT_FILES:
        raw = source(name)
        if name in hook_by_source:
            spec = hook_by_source[name]
            raw = _hook(raw, spec)
        target = AGENT_PACKAGE.removeprefix("./") + "/" + Path(name).name
        install(name, target, _rewrite(raw))
    for target, (name, raw) in staged_templates.items():
        install(name, target, raw)
    if _read(_path(core, MONITOR_TARGET)) != monitor:
        raise ValueError("original native monitor projection differs")
    outputs[MONITOR_TARGET] = {"source": MONITOR_SOURCE, "source_sha256": MONITOR_SHA256,
                               "sha256": MONITOR_SHA256, "bytes": len(monitor)}
    for spec in HOOKS:
        before = hook_sources[spec["source"]]
        after = _hook(before, spec)
        if not spec["source"].startswith("cmd/router-agent/"):
            target = _path(core, spec["target"])
            projected_before, projected_after = _rewrite(before, spec["source"]), _rewrite(after, spec["source"])
            _replace(target, projected_before, projected_after)
            outputs[spec["target"]] = {"source": spec["source"], "source_sha256": _digest(before),
                                      "sha256": _digest(projected_after), "bytes": len(projected_after)}
        passive_hooks.append({"source": spec["source"], "target": spec["target"],
                              "before_sha256": spec["before_sha256"],
                              "hooked_source_sha256": spec["after_sha256"],
                              "target_sha256": outputs[spec["target"]]["sha256"],
                              "edits_sha256": _digest(_canonical(spec["edits"])), "inverse_exact": True})
    prepared_hooks = []
    for spec in PREPARED_HOOKS:
        target = _path(core, spec["target"])
        before = _read(target)
        after = _hook(before, spec)
        if len(after) != spec["after_bytes"]:
            raise ValueError("qualification prepared PQ hook size changed")
        _replace(target, before, after)
        outputs[spec["target"]] = {"source": spec["source"], "source_sha256": source_inputs[spec["source"]],
                                  "sha256": _digest(after), "bytes": len(after)}
        prepared_hooks.append({"source": spec["source"], "target": spec["target"],
                               "source_sha256": source_inputs[spec["source"]],
                               "before_sha256": spec["before_sha256"], "after_sha256": spec["after_sha256"],
                               "edits_sha256": _digest(_canonical(spec["edits"])), "inverse_exact": True})
    for name, digest in source_inputs.items():
        if _digest(_read(_path(repo, name))) != digest:
            raise ValueError("production source changed before compiler admission")
    native = native_source_map(core)
    _native_pq_link(native_pq_link, native, repo)
    record = {"schema": 1, "purpose": PURPOSE, "source_head": source_head, "source_tree": source_tree,
              "core_pin": CORE, "agent_package": AGENT_PACKAGE, "worker_package": WORKER_PACKAGE,
              "compiled": False, "case_contract": CASE_CONTRACT, "native_environment": NATIVE_ENV,
              "complete_case_contract": COMPLETE_CASE_CONTRACT,
              "complete_ss_case_contract": COMPLETE_SS_CASE_CONTRACT,
              "complete_ss_only_case_contract": COMPLETE_SS_ONLY_CASE_CONTRACT,
              "complete_hy2_case_contract": COMPLETE_HY2_CASE_CONTRACT,
              "complete_hy2_retained_case_contract": COMPLETE_HY2_RETAINED_CASE_CONTRACT,
              "template_targets": TEMPLATES, "agent_sources": AGENT_FILES,
              "source_inputs": dict(sorted(source_inputs.items())), "outputs": dict(sorted(outputs.items())),
              "native_source_files": native, "native_source_map_sha256": _digest(_canonical(native)),
              "canonical_preparers": steps, "passive_hooks": passive_hooks,
              "prepared_hooks": prepared_hooks, "native_pq_link": native_pq_link,
              "original_desktop_tun": original_tun}
    validate_projection(record, source_head, repo)
    raw = _canonical(record)
    manifest = work / "projection-manifest.json"
    _write_new(manifest, raw)
    return {"schema": 1, "purpose": PURPOSE, "source_head": source_head, "source_tree": source_tree,
            "core_pin": CORE, "manifest_path": str(manifest), "manifest_sha256": _digest(raw),
            "agent_package": AGENT_PACKAGE, "worker_package": WORKER_PACKAGE,
            "test_binary": str(work / "native-append.test"), "worker_binary": str(work / "native-worker"),
            "cases": [row["name"] for row in CASE_CONTRACT["cases"]]}
