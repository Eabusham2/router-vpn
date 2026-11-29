package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"router-vpn/internal/common"
	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/mobilemultihop"
)

// Only the original authenticated native controller middleware issues this
// witness. The legacy loopback listener cannot export saved private material.
type privateCaptureOwnerKey struct{}

const privateImportedCaptureLimit = 2 << 20

type privateImportedCaptureRequest struct {
	ProfileID       string
	ProfileToken    string
	CatalogRevision string
}

type privateImportedCapture struct {
	Config  string `json:"config"`
	Capture string `json:"capture"`
}

var errPrivateImportedCapture = errors.New("private capture requires an unchanged literal, unlayered imported SS2022 node")

func decodePrivateImportedCaptureRequest(body io.Reader) (privateImportedCaptureRequest, error) {
	var q privateImportedCaptureRequest
	raw, err := io.ReadAll(io.LimitReader(body, 4097))
	if err != nil || len(raw) > 4096 {
		return q, errPrivateImportedCapture
	}
	fields, err := externalConnectJSONObject(raw)
	if err != nil || len(fields) != 3 {
		return q, errPrivateImportedCapture
	}
	for key, destination := range map[string]*string{
		"profile_id": &q.ProfileID, "expected_profile_token": &q.ProfileToken,
		"expected_catalog_revision": &q.CatalogRevision,
	} {
		value, exists := fields[key]
		if !exists || string(value) == "null" || json.Unmarshal(value, destination) != nil || *destination == "" {
			return q, errPrivateImportedCapture
		}
	}
	parts := strings.Split(q.CatalogRevision, ":")
	if !validProfileID(q.ProfileID) || !validExternalProfileExpectationToken(q.ProfileToken) || len(parts) != 2 || !validExternalProfileExpectationToken(parts[1]) {
		return q, errPrivateImportedCapture
	}
	epoch, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil || epoch == 0 || strconv.FormatUint(epoch, 10) != parts[0] {
		return q, errPrivateImportedCapture
	}
	return q, nil
}

func privateImportedCaptureEligible(profile common.RouterProfile) bool {
	// Check the literal before the shared imported predicate, whose separate
	// hostname family has a saved-resolver contract that this export does not own.
	if profile.External == nil || profile.External.Shadowsocks == nil {
		return false
	}
	address, err := netip.ParseAddr(profile.External.Shadowsocks.Server)
	return err == nil && address.Zone() == "" && !address.Is4In6() && !address.IsUnspecified() && !address.IsMulticast() &&
		desktopNodeChainImported(profile, "shadowsocks")
}

// Called with a.mu held and the original idle mutation operation retained.
func (a *app) privateImportedCaptureProfileLocked(q privateImportedCaptureRequest) (common.RouterProfile, error) {
	revision, err := a.candidateCatalogRevisionLocked()
	profile, found := a.profileByIDLocked(q.ProfileID)
	if err != nil || revision != q.CatalogRevision || !found || publicProfileToken(profile) != q.ProfileToken ||
		a.controllerClosingLocked() || profileSettingsBusy(a.state.Connected, a.state.Phase) || !privateImportedCaptureEligible(profile) {
		return common.RouterProfile{}, errPrivateImportedCapture
	}
	return cloneRouterProfile(profile), nil
}

func compilePrivateImportedCapture(ctx context.Context, profile common.RouterProfile) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || !privateImportedCaptureEligible(profile) {
		return nil, errPrivateImportedCapture
	}
	// The existing compiler rejects a hostname without its resolver. No lookup,
	// native runtime, file export or Server execution is acquired here.
	config, capture, endpoint, err := desktopImportedEntrySource(ctx, profile, nil)
	if err != nil || endpoint != profile.Endpoint {
		return nil, errPrivateImportedCapture
	}
	if _, err := mobilemultihop.NodeChainImportedMemberInput(config, capture); err != nil {
		return nil, errPrivateImportedCapture
	}
	raw, err := json.Marshal(privateImportedCapture{Config: config, Capture: capture})
	if err != nil || len(raw) > privateImportedCaptureLimit || ctx.Err() != nil {
		clear(raw)
		return nil, errPrivateImportedCapture
	}
	return raw, nil
}

func (a *app) exportPrivateImportedCapture(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	owner, _ := r.Context().Value(privateCaptureOwnerKey{}).(*ownedDesktopController)
	if owner == nil || owner != a.localController || !owner.hasCapturedCaller() || owner.retired() {
		http.Error(w, "private export requires the original authenticated desktop", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost || r.URL.RawQuery != "" {
		http.Error(w, "private export requires its explicit native Save action", http.StatusMethodNotAllowed)
		return
	}
	q, err := decodePrivateImportedCaptureRequest(r.Body)
	if err != nil {
		http.Error(w, "private export requires the original catalog and node revisions", http.StatusBadRequest)
		return
	}
	release, err := a.beginMutationOperation(r)
	if err != nil {
		http.Error(w, "disconnect and finish pending operations before exporting a private capture", http.StatusConflict)
		return
	}
	defer release()
	if err := desktopnetwork.LockContext(r.Context(), &a.mu); err != nil {
		http.Error(w, "private export was cancelled", http.StatusRequestTimeout)
		return
	}
	profile, err := a.privateImportedCaptureProfileLocked(q)
	a.mu.Unlock()
	if err != nil {
		http.Error(w, errPrivateImportedCapture.Error(), http.StatusConflict)
		return
	}
	raw, err := compilePrivateImportedCapture(r.Context(), profile)
	if err != nil {
		// Compiler failures can contain private configuration. Only this fixed
		// failure crosses HTTP or an ordinary native diagnostic surface.
		http.Error(w, "the captured node could not produce a private imported capture", http.StatusUnprocessableEntity)
		return
	}
	defer clear(raw)
	if err := desktopnetwork.LockContext(r.Context(), &a.mu); err != nil {
		http.Error(w, "private export was cancelled", http.StatusRequestTimeout)
		return
	}
	_, err = a.privateImportedCaptureProfileLocked(q)
	current := err == nil && owner == a.localController && !owner.retired() && r.Context().Err() == nil
	a.mu.Unlock()
	if !current {
		http.Error(w, "the original private export changed or was cancelled; reopen Save", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="router-vpn-private-capture.json"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
}
