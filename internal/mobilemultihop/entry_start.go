package mobilemultihop

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"router-vpn/internal/applexray"
	"router-vpn/internal/awgpolicy"
	"router-vpn/internal/multihoprelay"
	"router-vpn/internal/nativecomposite"
	"strings"
)

const EntryStartLayerTag = "routervpn-entry-start-layer"

type EntryStartLayer struct {
	Mode           string            `json:"mode"`
	Profile        map[string]string `json:"profile"`
	StartLayerPort int               `json:"start_layer_port,omitempty"`
}

// NewWithEntryStartLayer builds the normal frozen Local/Server/Auto controller,
// then encloses only its entry in the captured node's authenticated AES path.
// It never starts an engine or mutates the caller's profile. Both execution
// candidates, their node proofs and DNS continue to traverse that exact entry.
func NewWithEntryStartLayer(config, metadata, start string) (*Controller, error) {
	if start == "" {
		return New(config, metadata)
	}
	var selected Metadata
	if exactJSON([]byte(metadata), &selected, 16384) != nil {
		return nil, errors.New("invalid captured entry metadata")
	}
	if err := validateMetadataIdentityPins(metadata, selected); err != nil {
		return nil, err
	}
	if MAXMode(selected.EntryMode) || CompositeMode(selected.EntryMode) {
		return nil, errors.New("complete entry graph already owns its captured Start Layer")
	}
	var request EntryStartLayer
	if exactJSON([]byte(start), &request, 16384) != nil || request.Profile == nil {
		return nil, errors.New("invalid captured entry Start Layer")
	}
	if request.Mode != "aes-256-gcm" && request.Mode != "aes-256-gcm+xor-whitening" {
		return nil, errors.New("entry Start Layer requires authenticated AES; standalone XOR is not encryption")
	}
	if request.StartLayerPort != 0 && (request.StartLayerPort < 1024 || request.StartLayerPort > 65535) {
		return nil, errors.New("invalid captured entry Start Layer port")
	}
	profile, err := json.Marshal(request.Profile)
	if err != nil {
		return nil, err
	}
	if err := validatePairedStartService(string(profile), selected.EntryNodeID); err != nil {
		return nil, err
	}
	encoded, err := CompileProxyEntry(string(profile), "shadowsocks")
	if err != nil {
		return nil, errors.New("entry Start Layer requires its exact self-contained AES profile")
	}
	var outer map[string]any
	if exactJSON([]byte(encoded), &outer, 4<<20) != nil || len(outer) != 6 || outer["method"] != NativeStartLayerMethod {
		return nil, errors.New("entry Start Layer cannot discard extra transport policy")
	}
	password, ok := outer["password"].(string)
	if !ok || len(password) > 4096 {
		return nil, errors.New("invalid entry AES credential")
	}
	for _, part := range strings.Split(password, ":") {
		key, e := base64.StdEncoding.Strict().DecodeString(part)
		if e != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != part {
			return nil, errors.New("entry AES requires exact 256-bit keys")
		}
	}
	var captured Metadata
	if exactJSON([]byte(metadata), &captured, 16384) != nil {
		return nil, errors.New("invalid captured multihop metadata")
	}
	if captured.EntryStartLayer != "" && captured.EntryStartLayer != request.Mode {
		return nil, errors.New("entry Start Layer differs from the captured node selection")
	}
	captured.EntryStartLayer = ""
	baseMetadata, err := json.Marshal(captured)
	if err != nil {
		return nil, err
	}
	controller, err := New(config, string(baseMetadata))
	if err != nil {
		return nil, err
	}
	var graph map[string]any
	if exactJSON([]byte(controller.config), &graph, 4<<20) != nil {
		return nil, errors.New("invalid planned entry graph")
	}
	var entry map[string]any
	for _, list := range []string{"endpoints", "outbounds"} {
		values, _ := graph[list].([]any)
		for _, raw := range values {
			value, ok := raw.(map[string]any)
			if !ok {
				return nil, errors.New("invalid native transport")
			}
			if value["tag"] == EntryStartLayerTag {
				return nil, errors.New("entry Start Layer tag already has an owner")
			}
			if value["tag"] == controller.meta.EntryTag {
				if entry != nil {
					return nil, errors.New("entry Start Layer has ambiguous ownership")
				}
				entry = value
			}
		}
	}
	if entry == nil || entry["detour"] != nil {
		return nil, errors.New("entry already has another physical transport")
	}
	host, err := entryStartHost(entry, controller.meta.EntryMode)
	if err != nil {
		return nil, err
	}
	server, ok := outer["server"].(string)
	left, e1 := netip.ParseAddr(host)
	right, e2 := netip.ParseAddr(server)
	if !ok || e1 != nil || e2 != nil || left != right || !wireGuardServerIP(host) || !wireGuardServerIP(server) {
		return nil, errors.New("entry AES and native transport must belong to the same captured server")
	}
	api, err := privateAPI(controller.meta.EntryAPI)
	if err != nil {
		return nil, err
	}
	if !wireGuardServerIP(api.Hostname()) {
		return nil, errors.New("entry service has no valid private literal address")
	}
	if err = rewriteEntryStartHost(entry, controller.meta.EntryMode, api.Hostname()); err != nil {
		return nil, err
	}
	entry["detour"] = EntryStartLayerTag
	outer["tag"] = EntryStartLayerTag
	if request.Mode == "aes-256-gcm+xor-whitening" {
		outer["type"] = "routervpn-aes-xor"
		port := request.StartLayerPort
		if port == 0 {
			port = 8389
		}
		outer["server_port"] = port
	}
	graph["outbounds"] = append(graph["outbounds"].([]any), outer)
	result, err := json.Marshal(graph)
	if err != nil || len(result) > 4<<20 {
		return nil, errors.New("entry Start Layer graph exceeds its bound")
	}
	controller.meta.EntryStartLayer = request.Mode
	controller.config = string(result)
	return controller, nil
}

func entryStartHost(entry map[string]any, mode string) (string, error) {
	bad := errors.New("entry Start Layer lost its exact native transport")
	if awgpolicy.WireGuardFamily(mode) || IsPQMode(mode) {
		peers, ok := entry["peers"].([]any)
		if !ok || len(peers) != 1 {
			return "", bad
		}
		peer, ok := peers[0].(map[string]any)
		if !ok {
			return "", bad
		}
		if _, ok = exactStartPort(peer["port"]); !ok {
			return "", bad
		}
		host, ok := peer["address"].(string)
		if !ok {
			return "", bad
		}
		return host, nil
	}
	if XrayEntryMode(mode) {
		raw, ok := entry["config_json"].(string)
		if !ok {
			return "", bad
		}
		plan, err := applexray.Prepare(mode, []byte(raw))
		if err != nil {
			return "", bad
		}
		return plan.ServerHost, nil
	}
	if mode == "shadowsocks" || mode == "hysteria2" || multihoprelay.NaiveMode(mode) {
		if err := validateProxyEntry(entry, mode); err != nil {
			return "", bad
		}
		host, ok := entry["server"].(string)
		if !ok {
			return "", bad
		}
		return host, nil
	}
	return "", bad
}

func rewriteEntryStartHost(entry map[string]any, mode, host string) error {
	if awgpolicy.WireGuardFamily(mode) || IsPQMode(mode) {
		entry["peers"].([]any)[0].(map[string]any)["address"] = host
		if IsPQMode(mode) {
			pq, ok := entry["pq"].(map[string]any)
			if !ok {
				return errors.New("PQ entry lost its captured handshake")
			}
			address, ok := pq["endpoint"].(string)
			if !ok {
				return errors.New("PQ entry lost its handshake endpoint")
			}
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return errors.New("invalid captured PQ handshake endpoint")
			}
			pq["endpoint"] = net.JoinHostPort(host, port)
			raw, _ := json.Marshal(entry)
			runtime, err := PQRuntimeConfig(string(raw))
			if err != nil {
				return err
			}
			runtime.PQ.Erase()
		} else if mode != "wg" {
			raw, _ := json.Marshal(entry)
			if _, err := AmneziaRuntimeConfig(string(raw)); err != nil {
				return err
			}
		}
		return nil
	}
	if XrayEntryMode(mode) {
		var raw map[string]any
		if exactJSON([]byte(entry["config_json"].(string)), &raw, 4<<20) != nil {
			return errors.New("invalid original Xray entry")
		}
		raw["outbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["address"] = host
		encoded, err := json.Marshal(raw)
		if err != nil {
			return err
		}
		if _, err = applexray.Prepare(mode, encoded); err != nil {
			return err
		}
		entry["config_json"] = string(encoded)
		return nil
	}
	entry["server"] = host
	return validateProxyEntry(entry, mode)
}

// Ordinary source compilation cannot know which node a paired caller selected.
// Bind optional configured service metadata before that source is composed into
// either hop. Legacy captures without this metadata keep their original path.
func validatePairedStartService(profile, node string) error {
	assets, err := nodeProfileAssets(profile)
	if err != nil {
		return err
	}
	defer func() {
		for _, data := range assets {
			clear(data)
		}
	}()
	claim, present := assets[nativecomposite.SSServiceAsset]
	if !present {
		return nil
	}
	if !proofID.MatchString(node) {
		return errors.New("paired Start Layer lost its captured node")
	}
	return nativecomposite.ValidateSSServiceCompanion(assets["sing-box.json"], claim, node)
}
