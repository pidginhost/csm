// Package packaging carries the config files the packages install, so that
// `csm install` writes the same ones.
package packaging

import _ "embed"

// DefaultConfig is csm.yaml.default, installed as /etc/csm/csm.yaml.
//
//go:embed csm.yaml.default
var DefaultConfig []byte

// LogrotateConfig is installed as /etc/logrotate.d/csm.
//
// The audit log rotates with copytruncate on purpose: the daemon holds one
// append-only fd on it for the life of the process, so a rename-and-create
// rotation would leave every later event going to the rotated inode. maxsize
// permits early rotation if the host runs logrotate more often than daily;
// it does not cap growth between invocations.
//
//go:embed logrotate.conf
var LogrotateConfig string
