package config

import "time"

// EmailAVConfig holds email antivirus scanning settings.
type EmailAVConfig struct {
	Enabled            bool   `yaml:"enabled"`
	ClamdSocket        string `yaml:"clamd_socket"`
	ScanTimeout        string `yaml:"scan_timeout"`
	MaxAttachmentSize  int64  `yaml:"max_attachment_size"`
	MaxArchiveDepth    int    `yaml:"max_archive_depth"`
	MaxArchiveFiles    int    `yaml:"max_archive_files"`
	MaxExtractionSize  int64  `yaml:"max_extraction_size"`
	QuarantineInfected bool   `yaml:"quarantine_infected"`
	ScanConcurrency    int    `yaml:"scan_concurrency"`
	// FailMode controls behavior when scanning cannot complete.
	// "open" (default): deliver mail when engines are down, scans time out, or quarantine fails.
	// "tempfail": defer delivery (Exim retries later) when scanning cannot complete or infected mail cannot be quarantined.
	// A message that makes its attachment parse worker fail is deferred in either mode, except in observe mode.
	FailMode string `yaml:"fail_mode"`
	// KeepCrashSamples keeps copies of messages and tenant zips that crash
	// a parse worker, for diagnosis. They hold customer data.
	KeepCrashSamples bool `yaml:"keep_crash_samples"`
	// WorkerMemoryLimit caps the memory and swap of each attachment parse
	// worker, in bytes.
	WorkerMemoryLimit int64 `yaml:"worker_memory_limit"`
}

// Attachment parse worker memory cap: the default, and the floor below which
// ordinary messages would fail.
const (
	DefaultWorkerMemoryLimit = 512 << 20
	MinWorkerMemoryLimit     = 128 << 20
)

// ScanTimeoutDuration parses the ScanTimeout string as a time.Duration. A
// timeout that has already passed would fail every scan, so an unusable value
// gets the default.
func (c *EmailAVConfig) ScanTimeoutDuration() time.Duration {
	d, err := time.ParseDuration(c.ScanTimeout)
	if err != nil || d <= 0 {
		return defaultScanTimeout
	}
	return d
}

const defaultScanTimeout = 30 * time.Second

// DefaultClamdSocket is the socket assumed when the operator sets none. It is
// RHEL's clamd-scan path; other packagings put it elsewhere, which is what
// ResolveClamdSocket exists to cope with.
const DefaultClamdSocket = "/var/run/clamd.scan/clamd.sock"
