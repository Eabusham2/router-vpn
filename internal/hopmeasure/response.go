package hopmeasure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

const PathResponseSamples = 3
const PathResponseTimeout = 10 * time.Second

// PathResponse is a short live response measurement on an already proved
// path. It is separate from the durable fifty-sample benchmark
// and cannot enter direct-node TCP or ICMP rankings.
type PathResponse struct {
	Schema       int      `json:"schema"`
	Measurement  string   `json:"measurement"`
	Endpoint     string   `json:"endpoint"`
	Attempts     int      `json:"attempts"`
	Distribution *Latency `json:"distribution"`
}

// StartResponse accepts only the exit sealed into this retained native owner.
// DNS, endpoint, outbound, credentials and sample count are not caller inputs.
func (s *Service) StartResponse(id, exitID string) error {
	return s.StartResponseContext(context.Background(), id, exitID)
}

func (s *Service) StartResponseContext(ctx context.Context, id, exitID string) error {
	if s == nil || exitID == "" {
		return errors.New("a captured external exit is required")
	}
	for _, hop := range s.hops {
		if hop.ID == exitID && hop.Role == "exit" && hop.Kind == "public-path" && hop.Tag == "custom-exit" {
			return s.startContext(ctx, id, func(parent context.Context) {
				worker, cancel := context.WithTimeout(parent, PathResponseTimeout)
				defer cancel()
				s.runResponse(worker, id, hop)
			})
		}
	}
	return errors.New("live response belongs to the captured external exit")
}

func (s *Service) runResponse(ctx context.Context, id string, hop Hop) {
	verify := func() error {
		if boundary, ok := s.engine.(MeasurementBoundary); ok {
			if err := boundary.VerifyMeasurement(ctx); err != nil {
				return err
			}
		}
		return s.valid(ctx)
	}
	result := Result{ID: hop.ID, Role: hop.Role, Kind: hop.Kind, Label: hop.Label}
	boundaryFailure := verify()
	failure := boundaryFailure
	samples := make([]float64, 0, PathResponseSamples)
	if failure == nil {
		for len(samples) < PathResponseSamples {
			if failure = s.phase(ctx, id, fmt.Sprintf("exit: live HTTPS response %d/%d", len(samples)+1, PathResponseSamples)); failure != nil {
				break
			}
			value, err := s.provePublic(ctx, hop)
			if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value <= 0 {
				failure = errors.New("captured live HTTPS response failed")
				break
			}
			samples = append(samples, value)
		}
	}
	if boundaryFailure == nil {
		boundaryFailure = verify()
	}
	if failure == nil && boundaryFailure == nil && len(samples) == PathResponseSamples {
		result.Response = &PathResponse{Schema: 1, Measurement: "routed-https-response-after-tls",
			Endpoint: "https://" + PublicHost + "/__down?bytes=1", Attempts: PathResponseSamples, Distribution: distribution(samples)}
		result.Ready = true
	} else {
		// No partial score or raw native error may be published.
		result.Failure = "No complete current-path HTTPS response measurement"
	}
	finalError := s.valid(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Request != id || s.state.Complete {
		return
	}
	s.state.Complete = true
	s.state.Stage = "complete"
	if boundaryFailure != nil || ctx.Err() != nil || finalError != nil {
		s.state.Stage = "invalidated"
		s.state.Failure = "Session changed or live response measurement timed out"
		s.state.Results = []Result{}
		return
	}
	s.state.Results = []Result{result}
}

// StartOrderedResponseContext samples every retained prefix. Private nodes use
// their authenticated API; imported nodes use HTTPS through their own prefix.
func (s *Service) StartOrderedResponseContext(ctx context.Context, id string, samples int) error {
	if s == nil || !s.ordered || len(s.hops) < 2 || samples < 1 || samples > 10 {
		return errors.New("an ordered path and 1–10 responses are required")
	}
	entry, exit := s.hops[0], s.hops[len(s.hops)-1]
	if entry.Role != "entry" || exit.Role != "exit" || (entry.Kind != "private-node" && entry.Kind != "public-path") || exit.Kind != "private-node" && !(s.orderedExternalFinal && exit.Kind == "public-path" && entry.Kind == "private-node") {
		return errors.New("ordered live responses require the original private final endpoint")
	}
	return s.startPrefixResponsesContext(ctx, id, samples)
}

// StartPairResponseContext uses the two original legacy dial lanes, not the
// physical network or a newly selected route.
func (s *Service) StartPairResponseContext(ctx context.Context, id string, samples int) error {
	if s == nil || s.ordered || len(s.hops) != 2 || samples < 1 || samples > 10 {
		return errors.New("a retained pair and 1–10 responses are required")
	}
	entry, exit := s.hops[0], s.hops[1]
	privateEntry := entry.Kind == "private-node" && (entry.Tag == "entry-wg" || entry.Tag == "routervpn-hop-entry") && entry.Proof != exit.Proof
	publicEntry := entry.Kind == "public-path" && entry.Tag == "external-entry"
	if entry.Role != "entry" || exit.Role != "exit" || entry.ID == exit.ID || exit.Tag != "proxy" || exit.Kind != "private-node" || !(privateEntry || publicEntry) {
		return errors.New("legacy live responses require the original entry and private final endpoint")
	}
	return s.startPrefixResponsesContext(ctx, id, samples)
}

// StartPublicPathResponse measures each original lane when a public exit has
// a predecessor. A standalone exit retains its original single HTTPS result.
func (s *Service) StartPublicPathResponse(id, exitID string) error {
	if s == nil || s.ordered || len(s.hops) < 1 || len(s.hops) > 2 {
		return errors.New("a retained public exit with at most one predecessor is required")
	}
	if len(s.hops) == 1 {
		return s.StartResponse(id, exitID)
	}
	entry, exit := s.hops[0], s.hops[1]
	privateEntry := entry.Kind == "private-node" && (entry.Tag == "entry-wg" || entry.Tag == "routervpn-hop-entry" || entry.Tag == "external-entry")
	publicEntry := entry.Kind == "public-path" && entry.Tag == "external-entry"
	if entry.Role != "entry" || !(privateEntry || publicEntry) || exit.Role != "exit" ||
		exit.ID != exitID || exit.Kind != "public-path" || exit.Tag != "custom-exit" {
		return errors.New("public response requires the original predecessor and public exit")
	}
	return s.startPrefixResponsesContext(context.Background(), id, PathResponseSamples)
}

func (s *Service) startPrefixResponsesContext(ctx context.Context, id string, samples int) error {
	endpoints := s.hops
	return s.startContext(ctx, id, func(parent context.Context) {
		worker, cancel := context.WithTimeout(parent, PathResponseTimeout)
		defer cancel()
		rows := make([]Result, len(endpoints))
		verify := func() error {
			if boundary, ok := s.engine.(MeasurementBoundary); ok {
				if err := boundary.VerifyMeasurement(worker); err != nil {
					return err
				}
			}
			return s.valid(worker)
		}
		// Bound simultaneous probes while keeping longer paths inside the same
		// live-response deadline. Each worker retains its original dial lane.
		var joined sync.WaitGroup
		lanes := make(chan struct{}, 4)
		for i, hop := range endpoints {
			joined.Add(1)
			go func() {
				defer joined.Done()
				select {
				case lanes <- struct{}{}:
					defer func() { <-lanes }()
				case <-worker.Done():
					return
				}
				if verify() != nil || s.phase(worker, id, hop.Role+": live "+hop.Kind+" response") != nil {
					cancel()
					return
				}
				measured, err := s.latency(worker, hop, samples)
				if err != nil || verify() != nil {
					cancel()
					return
				}
				method, target := orderedResponseMethod(hop)
				rows[i] = Result{ID: hop.ID, Role: hop.Role, Kind: hop.Kind, Label: hop.Label, Ready: true,
					Response: &PathResponse{Schema: 1, Measurement: method, Endpoint: target, Attempts: samples, Distribution: measured}}
			}()
		}
		joined.Wait()
		valid := verify() == nil && worker.Err() == nil
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.state.Request != id || s.state.Complete {
			return
		}
		s.state.Complete = true
		if !valid {
			s.state.Stage = "invalidated"
			s.state.Failure = "The complete original path could not be measured"
			s.state.Results = []Result{}
			return
		}
		s.state.Stage = "complete"
		s.state.Results = rows
	})
}

func orderedResponseMethod(hop Hop) (string, string) {
	if hop.Kind == "public-path" {
		return "routed-https-response-after-tls", "https://" + PublicHost + "/__down?bytes=1"
	}
	return "routed-private-response-including-connection", ""
}

// OrderedResponseLatencies validates the complete retained inventory, including
// public prefixes. Server tags require the caller's captured Server execution.
func OrderedResponseLatencies(status Status, request string, samples int, endpoints []Hop, server bool) ([]Latency, error) {
	bad := errors.New("incomplete ordered path response")
	if request == "" || samples < 1 || samples > 10 || len(endpoints) < 2 || len(endpoints) > PhysicalTraversalDepth || status.Request != request || !status.Complete || !status.Drained || status.Stage != "complete" || status.Failure != "" || len(status.Results) != len(endpoints) {
		return nil, bad
	}
	values := make([]Latency, len(endpoints))
	seen := make(map[string]bool, len(endpoints))
	for i, original := range endpoints {
		row := status.Results[i]
		role := "intermediate"
		if i == 0 {
			role = "entry"
		} else if i == len(endpoints)-1 {
			role = "exit"
		}
		if seen[original.ID] || original.Kind != "private-node" && !(original.Kind == "public-path" && (orderedPrefixTag.MatchString(original.Tag) || server && orderedServerPrefixTag.MatchString(original.Tag))) {
			return nil, bad
		}
		seen[original.ID] = true
		r := row.Response
		method, target := orderedResponseMethod(original)
		if original.ID == "" || original.Label == "" || row.ID != original.ID || row.Label != original.Label || row.Kind != original.Kind || row.Role != role || !row.Ready ||
			row.Failure != "" || row.Idle != nil || row.Download != nil || row.Upload != nil || row.Benchmark != nil || r == nil || r.Schema != 1 ||
			r.Measurement != method || r.Endpoint != target || r.Attempts != samples || r.Distribution == nil {
			return nil, bad
		}
		d := r.Distribution
		if d.Samples != samples || d.Min > d.Median || d.Median > d.P90 || d.P90 > d.Max || math.IsNaN(d.Jitter) || math.IsInf(d.Jitter, 0) || d.Jitter < 0 || d.Jitter > d.Max-d.Min {
			return nil, bad
		}
		for _, v := range []float64{d.Min, d.Median, d.Average, d.P90, d.Max} {
			if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v > float64(PathResponseTimeout.Milliseconds()) || v < d.Min || v > d.Max {
				return nil, bad
			}
		}
		values[i] = *d
	}
	return values, nil
}

// CompletedOrderedResponseContext rechecks the retained service and its exact
// joined native request. Its endpoint IDs and labels come from the same source
// that opened the private measurement sockets.
func (s *Service) CompletedOrderedResponseContext(ctx context.Context, request string, samples int) (Status, error) {
	var state Status
	if s == nil || !s.ordered || len(s.hops) < 2 || s.valid(ctx) != nil {
		return state, errors.New("ordered response owner unavailable")
	}
	if json.Unmarshal([]byte(s.StatusContextJSON(ctx)), &state) != nil {
		return Status{}, errors.New("invalid ordered response status")
	}
	_, err := OrderedResponseLatencies(state, request, samples, s.hops, true)
	if err != nil {
		return Status{}, err
	}
	if err := s.valid(ctx); err != nil {
		return Status{}, err
	}
	return state, nil
}
