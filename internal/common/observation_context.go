package common

import (
	"context"
	"errors"
	"io"
	"net"
)

// ObservationContextOnly distinguishes an expired read from confirmed owner
// loss. A joined error is pure cancellation only if every constituent is;
// cancellation cannot hide a separately witnessed identity or lease failure.
func ObservationContextOnly(err error) bool {
	if err == nil {
		return false
	}
	if err == context.Canceled || err == context.DeadlineExceeded {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		causes := joined.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !ObservationContextOnly(cause) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return ObservationContextOnly(wrapped.Unwrap())
	}
	return false
}

// ObservationContextExpired accepts only the original expired caller and an
// error chain containing no independently witnessed non-context failure.
func ObservationContextExpired(ctx context.Context, err error) bool {
	return ctx != nil && ctx.Err() != nil && ObservationContextOnly(err) && errors.Is(err, ctx.Err())
}

// SocketClosedOnly accepts an already-closed result only when every original
// error leaf is an allowed closed sentinel. A joined transport or retirement
// failure must not release its owner merely because another leaf is closed.
// Only callers that already allow closed pipes should set allowClosedPipe.
func SocketClosedOnly(err error, allowClosedPipe bool) bool {
	if err == nil {
		return false
	}
	pending := []error{err}
	for remaining := 32; len(pending) != 0 && remaining > 0; remaining-- {
		last := len(pending) - 1
		cause := pending[last]
		pending = pending[:last]
		if cause == net.ErrClosed || allowClosedPipe && cause == io.ErrClosedPipe {
			continue
		}
		switch wrapped := cause.(type) {
		case interface{ Unwrap() []error }:
			children := wrapped.Unwrap()
			if len(children) == 0 || len(children) > remaining-1-len(pending) {
				return false
			}
			for _, child := range children {
				if child == nil {
					return false
				}
			}
			pending = append(pending, children...)
		case interface{ Unwrap() error }:
			child := wrapped.Unwrap()
			if child == nil {
				return false
			}
			pending = append(pending, child)
		default:
			return false
		}
	}
	return len(pending) == 0
}
