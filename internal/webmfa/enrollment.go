package webmfa

import "time"

// Enrollment is one credential's TOTP registration as the store keeps it.
// LastStep is the newest accepted time step, so a code is never reused.
type Enrollment struct {
	Secret     []byte    `json:"secret"`
	EnrolledAt time.Time `json:"enrolled_at"`
	LastStep   int64     `json:"last_step"`
}
