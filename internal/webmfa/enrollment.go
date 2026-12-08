package webmfa

import "time"

// Enrollment is one credential's TOTP registration as the store keeps it.
// LastStep is the newest accepted time step, so a code is never reused.
type Enrollment struct {
	Secret     []byte
	EnrolledAt time.Time
	LastStep   int64
}
