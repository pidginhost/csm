package firewall

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// CopyStamp marks state.json or lease.json as our copy of what the firewall
// database holds. Older versions ignore it and drop it when they write.
type CopyStamp struct {
	Store    string `json:"store"`
	Revision uint64 `json:"revision"`
	SHA256   string `json:"sha256"` // of the compact content without the stamp
}

// EncodeStateCopy returns state.json for older versions.
func EncodeStateCopy(s FirewallState, store string, revision uint64) ([]byte, error) {
	return encodeCopy(s, store, revision)
}

// EncodeLeaseCopy returns lease.json for older versions.
func EncodeLeaseCopy(c LeaseCheckpoint, store string, revision uint64) ([]byte, error) {
	return encodeCopy(c, store, revision)
}

// DecodeStateFile reads state.json. ours is nil if the file has no stamp or
// its content was changed after we wrote it.
func DecodeStateFile(data []byte) (s FirewallState, ours *CopyStamp, err error) {
	s, ours, err = decodeCopy[FirewallState](data)
	if err != nil {
		return FirewallState{}, nil, err
	}
	// The zero instant can carry a nonzero offset. The omitzero tag
	// discards it, which the store rejects as a lossy row.
	losesOffset := func(held HeldStamp) bool {
		if !held.Until.IsZero() {
			return false
		}
		_, offset := held.Until.Zone()
		return offset != 0
	}
	for i := range s.Blocked {
		if losesOffset(s.Blocked[i].Held) {
			return FirewallState{}, nil, errors.New("cannot save the held block's time offset")
		}
	}
	for i := range s.BlockedNet {
		if losesOffset(s.BlockedNet[i].Held) {
			return FirewallState{}, nil, errors.New("cannot save the held range's time offset")
		}
	}
	return s, ours, nil
}

// DecodeLeaseFile does the same for lease.json.
func DecodeLeaseFile(data []byte) (c LeaseCheckpoint, ours *CopyStamp, err error) {
	return decodeCopy[LeaseCheckpoint](data)
}

func encodeCopy(content any, store string, revision uint64) ([]byte, error) {
	raw, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	stamp, err := json.Marshal(CopyStamp{Store: store, Revision: revision, SHA256: copyDigest(raw)})
	if err != nil {
		return nil, err
	}
	raw = append(raw[:len(raw)-1], `,"copy":`...)
	raw = append(append(raw, stamp...), '}')
	var out bytes.Buffer
	if err = json.Indent(&out, raw, "", "  "); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func decodeCopy[T any](data []byte) (content T, ours *CopyStamp, err error) {
	var zero T
	if trimmed := bytes.TrimSpace(data); len(trimmed) == 0 || trimmed[0] != '{' {
		return zero, nil, errors.New("not a JSON object")
	}
	if err = json.Unmarshal(data, &content); err != nil {
		return zero, nil, err
	}
	// Even an unstamped file must be writable. time.Time accepts some
	// offsets on read that it cannot encode for the database.
	raw, err := json.Marshal(content)
	if err != nil {
		return zero, nil, fmt.Errorf("checking the copy: %w", err)
	}
	var mark struct {
		Copy *CopyStamp `json:"copy"`
	}
	// An unreadable stamp does not invalidate the content.
	valid := json.Unmarshal(data, &mark) == nil
	if !valid || mark.Copy == nil || mark.Copy.Store == "" ||
		mark.Copy.Revision == 0 || copyDigest(raw) != mark.Copy.SHA256 {
		return content, nil, nil
	}
	return content, mark.Copy, nil
}

func copyDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
