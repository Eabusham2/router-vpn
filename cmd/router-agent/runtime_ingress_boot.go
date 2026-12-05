package main

import (
	"context"
	"errors"
	"regexp"
	"time"
)

// Boot recovery uses the same read-only native ownership checks as enrollment.
// A matching chain/table name alone never authorizes replacement.
func verifyRuntimeIngress(wan string) error {
	if !regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`).MatchString(wan) {
		return errors.New("invalid runtime WAN interface")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	state, err := readEnrollmentNFTIngress(ctx, wan)
	if err != nil {
		return err
	}
	if state != nil {
		return nil
	}
	_, err = selectEnrollmentIPTIngress(ctx, wan)
	return err
}
