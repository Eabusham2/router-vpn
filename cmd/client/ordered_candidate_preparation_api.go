package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"router-vpn/internal/mobilemultihop"
	"strconv"
	"time"

	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/hopmeasure"
)

type orderedCandidatePreparedRequestEnvelope struct {
	orderedCandidateRequest
	Scope string `json:"scope"`
}

func orderedCandidatePreparedPurposeResponse(response map[string]any, scope string) map[string]any {
	response["scope"] = scope
	if orderedCandidateClosedScope(scope) {
		response["application_open"], response["dns_open"], response["proof_scope"] = false, false, "selected-prefix"
	}
	return response
}

func registerOrderedCandidatePreparedRoutes(h *http.ServeMux, a *app) {
	h.HandleFunc("/api/multihop/draft-candidates/catalog", a.orderedCandidatePreparedCatalog)
	h.HandleFunc("/api/multihop/draft-candidates", a.orderedCandidatePreparedRequest)
	h.HandleFunc("/api/multihop/draft-candidates/save-profile", a.saveOrderedCandidatePreparedProfile)
	h.HandleFunc("/api/multihop/draft-candidates/choose", a.saveOrderedCandidatePreparedProfile)
	h.HandleFunc("/api/multihop/draft-candidates/cancel", a.orderedCandidatePreparedCancel)
	h.HandleFunc("/api/multihop/saved-candidates/catalog", a.orderedCandidatePreparedCatalog)
	h.HandleFunc("/api/multihop/saved-candidates", a.orderedCandidatePreparedRequest)
	h.HandleFunc("/api/multihop/saved-candidates/cancel", a.orderedCandidatePreparedCancel)
	h.HandleFunc("/api/multihop/saved-candidates/save-profile", a.saveOrderedCandidatePreparedProfile)
}

func (a *app) orderedCandidatePreparedCatalog(w http.ResponseWriter, request *http.Request) {
	a.orderedCandidatePreparedCatalogWithNetwork(w, request, physicalNetworkIdentityContext)
}

func (a *app) orderedCandidatePreparedCatalogWithNetwork(w http.ResponseWriter, request *http.Request, observe func(context.Context) (string, error)) {
	isDraft := request.URL.Path == "/api/multihop/draft-candidates/catalog"
	if (!isDraft && request.Method != http.MethodGet) || (isDraft && request.Method != http.MethodPost) {
		http.Error(w, "invalid catalog request method", http.StatusMethodNotAllowed)
		return
	}
	if !nativeNodeChainPlatformSupported() {
		http.Error(w, "Temporary saved Local graphs require this platform's accepted native ordered controller.", http.StatusConflict)
		return
	}
	query := request.URL.Query()
	serverResponse, validIntent := takeCandidateServerIntent(query)
	positions := query["prefix_position"]
	text := ""
	if len(positions) == 1 {
		text = positions[0]
	}
	position, err := strconv.Atoi(text)
	scope := ""
	scopes, hasScope := query["scope"]
	if hasScope && len(scopes) == 1 {
		scope = scopes[0]
	}
	scope, scopeErr := normalizedOrderedCandidateSavedScope(scope)
	expected := 1
	if hasScope {
		expected = 2
	}
	if !validIntent || serverResponse && (!isDraft || scope != orderedCandidateSelectedDraftScope) || len(query) != expected || hasScope && (len(scopes) != 1 || scopes[0] == "") || scopeErr != nil || len(positions) != 1 || err != nil || strconv.Itoa(position) != text || position < 0 || position >= mobilemultihop.NodeChainExtendedLocalMaximumNodes {
		http.Error(w, "choose an exact saved packet prefix position", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), 12*time.Second)
	defer cancel()
	var view *orderedCandidatePreparedView
	if isDraft {
		if orderedCandidateAppendPurpose(scope) {
			if serverResponse || !orderedCandidatePrefixPlatformSupported() {
				http.Error(w, "append measurement requires the closed Local prefix controller", 409)
				return
			}
			appendRequest, decodeErr := decodeOrderedCandidateAppendRequest(http.MaxBytesReader(w, request.Body, multihopConnectRequestLimit))
			if decodeErr != nil || appendRequest.Purpose != scope || position != appendRequest.AppendPosition-1 {
				http.Error(w, "an exact incomplete prefix, next transport and kind, and device source are required", 400)
				return
			}
			view, err = captureOrderedCandidateAppendView(ctx, a, position, appendRequest, observe)
		} else {
			if (scope != orderedCandidateSavedPrefixScope && scope != orderedCandidateSelectedDraftScope) || scope == orderedCandidateSavedPrefixScope && !orderedCandidatePrefixPlatformSupported() {
				http.Error(w, "the requested draft measurement scope is unavailable", http.StatusConflict)
				return
			}
			draft, decodeErr := decodeMultihopConnectRequest(http.MaxBytesReader(w, request.Body, multihopConnectRequestLimit))
			if decodeErr != nil || !orderedCandidateDraftScopeMatches(scope, &draft) {
				http.Error(w, "an exact editor draft with matching execution and original public source tokens is required", 400)
				return
			}
			view, err = captureOrderedCandidatePreparedSelection(candidateServerIntent(ctx, serverResponse), a, position, scope, &draft, observe)
		}
	} else {
		view, err = captureOrderedCandidatePreparedViewScope(ctx, a, position, scope, observe)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	control := viaEntryControlFor(a)
	if err := desktopnetwork.LockContext(ctx, &control.mu); err != nil {
		http.Error(w, err.Error(), 408)
		return
	}
	if err := rememberOrderedCandidatePreparedViewLocked(control, view); err != nil {
		control.mu.Unlock()
		http.Error(w, err.Error(), http.StatusTooManyRequests)
		return
	}
	control.preparedView = view
	control.mu.Unlock()
	note := "Test temporarily proves the complete saved Local graph, measures 50 TCP connection handshakes per candidate through its prefix, then returns Home to DOWN before review. This requires a reachable original final node and does not authenticate candidate credentials. Save creates a separate next-connection profile."
	if scope == orderedCandidateSavedPrefixScope {
		note = "Test privately proves only the selected saved prefix, keeps application traffic and DNS closed, measures 50 TCP connection handshakes per candidate, then stops the temporary native path before review. It does not authenticate candidate credentials. Save creates a complete separate profile for the next connection."
	}
	metric := candidateViewMetric(view.prefixes, view.position)
	if metric == hopmeasure.CandidatePrivateResponseMeasurement {
		note = "50 authenticated responses from each paired candidate's private agent through the selected prefix. Review follows native path cleanup."
	} else if metric == hopmeasure.CandidatePublicResponseMeasurement {
		note = "50 HTTPS responses after TLS through the captured prefix and each imported candidate, verifying its recorded public exit IP. Review follows native cleanup. Save and Use retain the original suffix and public final."
	}
	response := orderedCandidatePreparedPurposeResponse(map[string]any{"schema": 1, "view_token": view.token,
		"expires_at": view.expires.UnixMilli(), "prefix_position": view.position, "prefixes": view.prefixes,
		"candidates": view.candidates, "samples": 50, "measurement": metric,
		"note": note}, scope)
	if view.append == nil {
		addOrderedPublicCandidateSource(response, view.selection, view.position, metric)
	}
	view.addResponseSource(response)
	if isDraft {
		response["origin"] = "editor-draft"
		response["requested_execution"] = view.requestedExecution()
		if view.append != nil {
			response["note"] = "Measure 50 authenticated responses through this exact incomplete prefix. The temporary path closes before Choose appends the node to the editor; choose a real final before saving a complete connection."
			if metric == hopmeasure.CandidatePublicResponseMeasurement {
				response["note"] = "Measure 50 HTTPS responses through this exact prefix and each imported Shadowsocks candidate, verifying its recorded public exit IP. The temporary path closes before Choose appends the node; choose a real final before saving a complete connection."
			}
		} else if len(view.responseOwners) > 0 {
			publishCandidateResponseOwners(response, view.responseOwners, "")
			publishSelectedResponseSource(response, metric, view.responseNodes)
			if metric == hopmeasure.CandidatePublicResponseMeasurement {
				response["note"] = "Test measures 50 HTTPS responses after TLS through the selected prefix. Server verifies the independently registered candidate and its expected public exit IP."
			} else {
				response["note"] = "Test measures 50 authenticated responses through the selected execution. Server requires the paired candidate to be registered on the original server."
			}
		} else if metric == hopmeasure.CandidatePrivateResponseMeasurement && view.draft.Execution == "auto" {
			response["required_selected_execution"] = "local"
			response["note"] = "If Compare selects Local, measure 50 authenticated responses through the captured prefix. Choose a candidate to save a separate final profile."
			if len(view.responseNodes) != 0 {
				response["response_source_nodes"] = view.responseNodes
			}
		} else if metric == hopmeasure.CandidateTCPMeasurement {
			response["note"] = "Measure linked TCP candidates through the selected draft prefix, then add a validated hop after the temporary route closes."
		}
	}
	viaEntryJSON(w, response)
}

func (a *app) orderedCandidatePreparedRequest(w http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodGet {
		a.orderedCandidatePreparedStatus(w, request)
		return
	}
	if !nativeNodeChainPlatformSupported() {
		http.Error(w, "Temporary ordered native preparation is unavailable on this platform.", 409)
		return
	}
	var q orderedCandidatePreparedRequestEnvelope
	if !viaEntryDecode(w, request, &q) {
		return
	}
	scope, scopeErr := normalizedOrderedCandidateSavedScope(q.Scope)
	if scopeErr != nil {
		http.Error(w, scopeErr.Error(), 400)
		return
	}
	q.Scope = scope
	if !validViaEntryRequestID(q.RequestID) || q.ViewToken == "" || q.Samples != 50 || q.PrefixPosition < 0 || q.PrefixPosition >= mobilemultihop.NodeChainExtendedLocalMaximumNodes || len(q.CandidateIDs) < 1 {
		http.Error(w, "an exact saved view, distinct candidate IDs and 50 samples are required", 400)
		return
	}
	control := viaEntryControlFor(a)
	if err := desktopnetwork.LockContext(request.Context(), &control.mu); err != nil {
		http.Error(w, err.Error(), 408)
		return
	}
	view := control.preparedView
	valid := view != nil && view.isDraft() == (request.URL.Path == "/api/multihop/draft-candidates") && view.token == q.ViewToken && view.scopeValue() == scope && view.position == q.PrefixPosition && time.Now().Before(view.expires)
	if valid {
		valid = reserveOrderedCandidatePreparedAdmissionLocked(control, q.RequestID, view) == nil
	}
	control.mu.Unlock()
	if !valid {
		http.Error(w, "saved candidate view changed or expired; refresh", 409)
		return
	}
	admission, stopAdmission := context.WithTimeout(request.Context(), 12*time.Second)
	defer stopAdmission()
	lifetime, stopLifetime := context.WithTimeout(context.Background(), viaEntryRequestTimeout)
	inventoryIDs, inventorySHA, executionSourceSHA := view.appendExecutionInventoryRequest()
	p, err := beginOrderedCandidatePreparationWithLifetime(admission, lifetime, a,
		orderedCandidatePreparationRequest{draft: view.draft, append: view.append, inventoryCandidateIDs: inventoryIDs, inventorySHA: inventorySHA, executionSourceSHA: executionSourceSHA, serverResponse: view.catalog.serverResponse, Scope: scope, RequestID: q.RequestID, Position: q.PrefixPosition, CandidateIDs: q.CandidateIDs, Samples: q.Samples}, physicalNetworkIdentityContext)
	if err != nil {
		stopLifetime()
		http.Error(w, err.Error(), 409)
		return
	}
	if !view.matchesPreparation(p, time.Now()) {
		stopLifetime()
		err := p.finish()
		http.Error(w, errors.Join(err, errors.New("saved view no longer matches its exact admitted sources; refresh")).Error(), 409)
		return
	}
	if err := desktopnetwork.LockContext(admission, &control.mu); err != nil {
		stopLifetime()
		_ = p.finish()
		http.Error(w, err.Error(), 408)
		return
	}
	if control.preparedView != view || control.owner != p.owner || p.owner.cancelled || admission.Err() != nil {
		control.mu.Unlock()
		stopLifetime()
		_ = p.finish()
		http.Error(w, "saved view was replaced or cancelled before worker handoff", 409)
		return
	}
	job := &orderedCandidatePreparedJob{view: view, preparation: p}
	p.owner.prepared = job
	response := orderedCandidatePreparedResponseLocked(p.owner, time.Now())
	control.mu.Unlock()
	// The original registered owner, not this response's request context,
	// owns all subsequent native work. Stop/Cancel still waits for its done.
	go runOrderedCandidatePreparedJob(p, job, stopLifetime)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
	viaEntryJSON(w, response)
}

func runOrderedCandidatePreparedJob(p *orderedCandidatePreparation, job *orderedCandidatePreparedJob, stopLifetime context.CancelFunc) {
	defer stopLifetime()
	runtime, failure := p.startRuntime(p.operation)
	if failure == nil {
		failure = p.measureRuntime(p.operation, runtime, func(id string, result hopmeasure.CandidateStatus, err error) {
			p.control.mu.Lock()
			defer p.control.mu.Unlock()
			if err != nil {
				row := viaEntryCandidateError{ID: id, Error: "No complete valid 50-sample receipt for the captured measurement."}
				var failure *desktopNodeCandidatePrefixFailure
				switch {
				case errors.As(err, &failure):
					row.Error, row.WorkerFailure = failure.Error(), failure.worker
				case errors.Is(err, context.DeadlineExceeded):
					row.Error = "The host stopped the candidate measurement (context deadline exceeded)."
				case errors.Is(err, context.Canceled):
					row.Error = "The host stopped the candidate measurement (context canceled)."
				}
				job.failures = append(job.failures, row)
			} else {
				job.results = append(job.results, result)
			}
		})
	}
	if failure == nil {
		failure = p.finishForReview(job)
	}
	if failure == nil {
		return
	}
	p.control.mu.Lock()
	job.accepted, job.current = false, ""
	job.failure = "Temporary candidate Test did not complete: " + boundedMTUDetail([]byte(failure.Error()))
	p.control.mu.Unlock()
	cleanup := p.finish()
	p.mu.Lock()
	down := p.nativeDown
	p.mu.Unlock()
	p.control.mu.Lock()
	job.accepted, job.nativeDown, job.current = false, down, ""
	job.failure = "Temporary candidate Test did not complete: " + boundedMTUDetail([]byte(failure.Error()))
	if cleanup != nil {
		job.cleanupError = "Original native or network observer cleanup is pending; Cancel retries the retained owner."
	}
	p.control.mu.Unlock()
}

func orderedCandidatePreparedResponseLocked(owner *viaEntryOwner, now time.Time) map[string]any {
	job := owner.prepared
	reviewing := !owner.running && !owner.cancelled && job.accepted && job.nativeDown &&
		!job.preparation.invalidated.Load() && now.Before(job.expires) && job.saved == nil && !owner.drained
	rows := []hopmeasure.CandidateStatus{}
	if reviewing && job.preparation.runtime != nil && job.preparation.runtime.catalog != nil {
		for _, row := range job.results {
			if validateOrderedCandidatePreparedStatus(job.preparation, row.CandidateID, row, now) == nil {
				rows = append(rows, row)
			}
		}
	}
	sortOrderedCandidateResults(rows)
	cleanupPending := !owner.running && !owner.drained && !reviewing
	response := map[string]any{"schema": 1, "request_id": owner.id,
		"view_token": job.view.token, "prefix_position": job.view.position, "running": owner.running,
		"drained": owner.drained, "cancelled": owner.cancelled, "native_down": job.nativeDown,
		"accepted": reviewing && len(rows) > 0, "reviewing": reviewing, "cleanup_pending": cleanupPending,
		"current_candidate": job.current, "results": rows, "errors": append([]viaEntryCandidateError{}, job.failures...),
		"failure": job.failure, "cleanup_error": job.cleanupError, "measurement": candidateViewMetric(job.view.prefixes, job.view.position),
		"active_path_changed": false, "saved_profile_id": "", "started": true, "admission_cancelled": false}
	if job.preparation.appendExecutionPreparation != nil {
		executionRows := make([]json.RawMessage, 0, len(rows))
		for _, row := range rows {
			if raw, err := job.preparation.retainedAppendExecutionResult(row.CandidateID, row, now); err == nil {
				executionRows = append(executionRows, raw)
			}
		}
		response["results"] = executionRows
		response["accepted"] = reviewing && len(executionRows) > 0
	}
	job.view.addResponseSource(response)
	if job.view.draft != nil {
		response["requested_execution"] = job.view.draft.Execution
		if len(job.view.responseOwners) > 0 {
			publishCandidateResponseOwners(response, job.view.responseOwners, "")
			publishSelectedResponseSource(response, candidateViewMetric(job.view.prefixes, job.view.position), job.view.responseNodes)
		} else if job.view.draft.Execution == "auto" && response["measurement"] == hopmeasure.CandidatePrivateResponseMeasurement {
			response["required_selected_execution"] = "local"
			if len(job.view.responseNodes) != 0 {
				response["response_source_nodes"] = job.view.responseNodes
			}
		}
		// The worker completes the captured graph before returning any scores.
		// Its terminal publication synchronizes access to the immutable receipt.
		if !owner.running && job.preparation.runtime != nil && job.preparation.runtime.selectedReady != nil {
			ready := job.preparation.runtime.selectedReady
			response["selected_execution"], response["selection_epoch"] = ready.Progress.Execution, ready.SelectionEpoch
			publishCandidateResponseOwners(response, job.view.responseOwners, ready.Progress.Execution)
		}
	}
	if job.saved != nil {
		response["saved_profile_id"], response["profile_id"], response["profile_name"], response["saved"] = job.saved.ID, job.saved.ID, job.saved.Name, true
		if job.savedRequest != nil && (job.view.draft != nil || job.view.candidateMode != "" || response["measurement"] == hopmeasure.CandidatePublicResponseMeasurement) {
			response["proposal_action"], response["candidate_id"], response["proposed_path"] = job.savedAction, job.savedCandidate, job.savedRequest.ProposedPath
		}
	}
	if job.view.isDraft() {
		response["origin"] = "editor-draft"
	}
	return orderedCandidatePreparedPurposeResponse(response, job.view.scopeValue())
}

// A lost Save response followed by Cancel must still expose the already
// committed profile. Legacy/connected cancellation keeps its existing reply.
func orderedCandidatePreparedCancelResponse(control *viaEntryControl, owner *viaEntryOwner, failure error) map[string]any {
	if owner == nil {
		return nil
	}
	control.mu.Lock()
	defer control.mu.Unlock()
	return orderedCandidatePreparedCancelResponseLocked(owner, failure)
}

// Caller holds the original control mutex. The saved-admission reply also
// uses this path after a nonblocking snapshot, including after caller timeout.
func orderedCandidatePreparedCancelResponseLocked(owner *viaEntryOwner, failure error) map[string]any {
	if owner == nil {
		return nil
	}
	if owner.prepared == nil {
		return nil
	}
	if failure != nil {
		owner.prepared.cleanupError = "Original temporary cleanup is pending; Cancel retries the same owner."
	} else if owner.drained && !(owner.prepared.saved != nil && owner.prepared.failure != "") {
		owner.prepared.cleanupError = ""
	}
	response := orderedCandidatePreparedResponseLocked(owner, time.Now())
	response["ok"] = failure == nil && owner.drained
	return response
}

func (a *app) orderedCandidatePreparedStatus(w http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	ids := query["request_id"]
	if len(query) != 1 || len(ids) != 1 || !validViaEntryRequestID(ids[0]) {
		http.Error(w, "exact temporary candidate request identity required", 400)
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), 8*time.Second)
	defer cancel()
	control := viaEntryControlFor(a)
	if err := desktopnetwork.LockContext(ctx, &control.mu); err != nil {
		http.Error(w, err.Error(), 408)
		return
	}
	owner := control.owner
	if owner == nil || owner.id != ids[0] || owner.prepared == nil || owner.prepared.view == nil ||
		owner.prepared.view.isDraft() != (request.URL.Path == "/api/multihop/draft-candidates") {
		control.mu.Unlock()
		http.Error(w, "original temporary candidate job is no longer retained", 409)
		return
	}
	job := owner.prepared
	observe := !owner.running && !owner.cancelled && !owner.drained && job.accepted && job.saved == nil
	control.mu.Unlock()
	if observe {
		if err := desktopnetwork.LockContext(ctx, &owner.closeMu); err != nil {
			http.Error(w, err.Error(), 408)
			return
		}
		if err := desktopnetwork.LockContext(ctx, &control.mu); err != nil {
			owner.closeMu.Unlock()
			http.Error(w, err.Error(), 408)
			return
		}
		observe = control.owner == owner && !owner.running && !owner.cancelled && !owner.drained && job.accepted && job.saved == nil
		control.mu.Unlock()
		var failure error
		if observe {
			failure = job.preparation.reviewCurrent(ctx)
		}
		if failure != nil {
			cleanup := job.preparation.retire(ctx)
			control.mu.Lock()
			job.accepted = false
			job.failure = "Original saved source, Home or physical network changed; retest."
			owner.drained = cleanup == nil
			if cleanup != nil {
				job.cleanupError = "Original observer cleanup remains pending; Cancel retries it."
			}
			control.mu.Unlock()
		}
		owner.closeMu.Unlock()
	}
	if err := desktopnetwork.LockContext(ctx, &control.mu); err != nil {
		http.Error(w, err.Error(), 408)
		return
	}
	if control.owner != owner {
		control.mu.Unlock()
		http.Error(w, "original temporary candidate owner was replaced", 409)
		return
	}
	response := orderedCandidatePreparedResponseLocked(owner, time.Now())
	control.mu.Unlock()
	viaEntryJSON(w, response)
}
