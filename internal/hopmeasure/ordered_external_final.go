package hopmeasure

import (
	"context"
	"errors"
)

// NewOrderedExternalFinalContext admits an authenticated private entry followed
// by separately captured public HTTPS observations at every stream, including the exit.
func NewOrderedExternalFinalContext(ctx context.Context, engine Engine, hops []Hop) (*Service, error) {
	return newOrderedExternalFinal(ctx, engine, hops, false)
}

// NewOrderedExternalFinalServerContext binds every public suffix position,
// including the exit, to the same selected Server branch digest.
func NewOrderedExternalFinalServerContext(ctx context.Context, engine Engine, hops []Hop) (*Service, error) {
	return newOrderedExternalFinal(ctx, engine, hops, true)
}

func newOrderedExternalFinal(ctx context.Context, engine Engine, hops []Hop, server bool) (*Service, error) {
	if len(hops) < 3 || len(hops) > PhysicalTraversalDepth || hops[0].Kind != "private-node" {
		return nil, errors.New("ordered external exit requires the captured private entry and original public streams")
	}
	public := make(map[int]bool, len(hops)-1)
	for i := 1; i < len(hops); i++ {
		if hops[i].Kind != "public-path" {
			return nil, errors.New("ordered external stream has no public response authority")
		}
		public[i] = true
	}
	s, err := newOrderedInventoryContext(ctx, engine, hops, true, public, server, len(hops) > 8)
	if err != nil {
		return nil, err
	}
	s.orderedExternalFinal = true
	return s, nil
}

// NewRegisteredGraphContext receives the role mask from the original compiled
// graph. Every private API or public HTTPS row still passes the ordered tag and
// credential checks, including the common Server generation on every front.
func NewRegisteredGraphContext(ctx context.Context, engine Engine, hops []Hop, mask []bool, server bool) (*Service, error) {
	if len(hops) < 2 || len(mask) != len(hops) || server && mask[0] || len(hops) > PhysicalTraversalDepth {
		return nil, errors.New("registered measurement lost its complete original graph")
	}
	public := make(map[int]bool)
	for i, h := range hops {
		if mask[i] != (h.Kind == "public-path") {
			return nil, ErrStale
		}
		if mask[i] {
			public[i] = true
		}
	}
	s, err := newOrderedInventoryContext(ctx, engine, hops, true, public, server, true)
	if err == nil {
		s.orderedExternalFinal = mask[len(mask)-1]
	}
	return s, err
}
