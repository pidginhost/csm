package integrity

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/internal/config"
)

var configWriteMu sync.Mutex

// ConfigWriteMutex serializes complete read-validate-write transactions for
// the main configuration. Callers must take it before reading csm.yaml, not
// only around the final rename, or an ETag check can race another writer.
func ConfigWriteMutex() *sync.Mutex {
	return &configWriteMu
}

// WriteConfigBytesAtomic writes data to path with the same atomic-rename
// semantics SignAndSaveAtomic uses. Intended for paths that ship pre-signed
// bytes (e.g. restoring a snapshot whose hash already matches its content)
// where re-signing would mutate the integrity block we want to preserve.
func WriteConfigBytesAtomic(path string, data []byte) error {
	return writeConfig(SignedConfig{Path: path, Bytes: data})
}

// SignAndSavePreserving writes editedBytes to path after patching
// integrity.binary_hash and integrity.config_hash inside the byte
// stream itself, not by re-marshaling the cfg. Operator comments and
// untouched formatting outside the integrity block survive
// byte-for-byte.
//
// Verifies the final bytes decode as a config and match
// intendedClone under reflect.DeepEqual (with integrity fields
// normalised). Mismatch aborts the write.
//
// Atomic write semantics match SignAndSaveAtomic: same-directory
// tempfile, fsync, rename. On success, intendedClone.Integrity.BinaryHash
// and .ConfigHash are updated in place to reflect the hashes written to
// disk. intendedClone.ConfigFile must equal path and intendedClone.ConfigDir
// must equal confDir.
func SignAndSavePreserving(path, confDir string, editedBytes []byte, intendedClone *config.Config, binaryHash string) error {
	frags, err := config.ConfDirFragmentDigestInput(confDir)
	if err != nil {
		return fmt.Errorf("hashing conf.d: %w", err)
	}
	return signAndSavePreserving(path, confDir, editedBytes, intendedClone, binaryHash, frags)
}

// signAndSavePreserving signs over fragments the caller already read, so a
// caller that checked those bytes signs exactly what it checked.
func signAndSavePreserving(path, confDir string, editedBytes []byte, intendedClone *config.Config, binaryHash string, frags []config.ConfDirFragment) error {
	if intendedClone == nil {
		return fmt.Errorf("intendedClone is nil")
	}
	if intendedClone.ConfigFile != path {
		return fmt.Errorf("intendedClone.ConfigFile=%q does not match path=%q", intendedClone.ConfigFile, path)
	}
	if intendedClone.ConfigDir != confDir {
		return fmt.Errorf("intendedClone.ConfigDir=%q does not match confDir=%q", intendedClone.ConfigDir, confDir)
	}

	// Adding the block can change which blank lines the hash skips, so a
	// missing one has to exist before the bytes are hashed.
	var top map[string]yaml.Node
	if err := yaml.Unmarshal(editedBytes, &top); err != nil {
		return fmt.Errorf("parse edited config: %w", err)
	}
	if _, ok := top["integrity"]; !ok {
		withBlock, err := config.YAMLEdit(editedBytes, []config.YAMLChange{{Path: []string{"integrity"}}})
		if err != nil {
			return fmt.Errorf("add integrity block: %w", err)
		}
		editedBytes = withBlock
	}

	// Hash the operator-edited bytes before the integrity scalars are
	// rewritten. HashConfigStableBytes ignores the integrity block, so
	// the stored hash still matches the final file after the integrity
	// patch.
	newConfigHash := HashConfigStableBytes(editedBytes)

	// Cover the conf.d fragments merged on top of this main config. Empty
	// when there are none, leaving conf.d-free configs byte-identical to
	// their prior baseline.
	newConfdHash, fragmentContents := confdSnapshot(frags, intendedClone.ConfD.IntegrityExempt)

	patched, err := config.YAMLEdit(editedBytes, []config.YAMLChange{
		{Path: []string{"integrity", "binary_hash"}, Value: binaryHash},
		{Path: []string{"integrity", "config_hash"}, Value: newConfigHash},
		{Path: []string{"integrity", "confd_hash"}, Value: newConfdHash},
	})
	if err != nil {
		return fmt.Errorf("patch integrity scalars: %w", err)
	}
	if stripIntegrityBlock(string(patched)) != stripIntegrityBlock(string(editedBytes)) {
		return fmt.Errorf("integrity patch drift: bytes outside integrity block changed")
	}

	decoded, err := decodeForSigning(patched)
	if err != nil {
		return fmt.Errorf("verify decode: %w", err)
	}
	decoded.ConfigFile = path
	decoded.ConfigDir = confDir

	expected := *intendedClone
	expected.Integrity.BinaryHash = binaryHash
	expected.Integrity.ConfigHash = newConfigHash
	expected.Integrity.ConfdHash = newConfdHash

	if !reflect.DeepEqual(decoded, &expected) {
		return fmt.Errorf("yaml rewrite drift: decoded config does not match intended clone")
	}

	intendedClone.Integrity.BinaryHash = binaryHash
	intendedClone.Integrity.ConfigHash = newConfigHash
	intendedClone.Integrity.ConfdHash = newConfdHash

	return writeConfig(SignedConfig{Path: path, Bytes: patched, ConfdHash: newConfdHash, Fragments: fragmentContents})
}

// SignedConfig is a signed main config ready to write: the bytes for Path
// and the conf.d fragment record they were signed over.
type SignedConfig struct {
	Path      string `json:"path"`
	Bytes     []byte `json:"bytes"`
	ConfdHash string `json:"confd_hash"`
	// Nil preserves the existing backup and fragment record for an exact-byte restore.
	Fragments map[string][]byte `json:"fragments"`
}

// WriteSignedConfig keeps the previous file as <path>.bak, records the
// fragments, then replaces the config atomically. With nil Fragments it
// restores only the main file, leaving both sidecars untouched.
func WriteSignedConfig(c SignedConfig) error {
	if c.Fragments == nil {
		return atomicWriteFile(c.Path, c.Bytes, 0o600)
	}
	if err := keepPreviousConfig(c.Path, c.Bytes); err != nil {
		return err
	}
	// The record goes first: if the config write then fails, the record
	// names a digest the config does not carry and is ignored, rather than
	// a signed config being left without one.
	if err := writeFragmentRecord(c.Path, c.ConfdHash, c.Fragments); err != nil {
		return err
	}
	return atomicWriteFile(c.Path, c.Bytes, 0o600)
}

// ConfigWriteCommand is the csm subcommand that writes a signed config for a
// process that cannot write the config's directory itself.
const ConfigWriteCommand = "config-write"

// maxSignedConfigBytes bounds the JSON a config-write helper accepts: the
// config and its conf.d fragments, base64-encoded.
const maxSignedConfigBytes = 16 << 20

// ReadSignedConfig decodes the one signed config a helper receives. It
// refuses unknown members, oversized input, and a path that is not an
// absolute, clean .yaml or .yml file resolving to a YAML target. The config
// and any supplied fragment record must match their recorded digests.
func ReadSignedConfig(r io.Reader) (SignedConfig, error) {
	var c SignedConfig
	data, err := io.ReadAll(io.LimitReader(r, maxSignedConfigBytes+1))
	if err != nil {
		return c, err
	}
	if len(data) > maxSignedConfigBytes {
		return c, errors.New("signed config too large")
	}
	if decodeErr := jsonv2.Unmarshal(data, &c, jsonv2.RejectUnknownMembers(true)); decodeErr != nil {
		return c, fmt.Errorf("decode signed config: %w", decodeErr)
	}
	if !filepath.IsAbs(c.Path) || filepath.Clean(c.Path) != c.Path {
		return c, fmt.Errorf("config path %q is not an absolute, clean path", c.Path)
	}
	if ext := filepath.Ext(c.Path); ext != ".yaml" && ext != ".yml" {
		return c, fmt.Errorf("config path %q is not a YAML file", c.Path)
	}
	target, err := ResolveConfigWritePath(c.Path)
	if err != nil {
		return c, err
	}
	if ext := filepath.Ext(target); ext != ".yaml" && ext != ".yml" {
		return c, errors.New("resolved config target is not a YAML file")
	}
	c.Path = target
	cfg, err := decodeForSigning(c.Bytes)
	if err != nil {
		return c, errors.New("signed config is not a valid CSM configuration")
	}
	if cfg.Integrity.ConfigHash == "" || HashConfigStableBytes(c.Bytes) != cfg.Integrity.ConfigHash {
		return c, errors.New("signed config content does not match its integrity hash")
	}
	if c.Fragments != nil {
		if cfg.Integrity.ConfdHash != c.ConfdHash {
			return c, errors.New("fragment digest does not match signed config")
		}
		if validateErr := (fragmentRecord{ConfdHash: c.ConfdHash, Fragments: c.Fragments}).validate(); validateErr != nil {
			return c, validateErr
		}
	} else if c.ConfdHash != "" {
		return c, errors.New("fragment digest supplied without fragment contents")
	}
	return c, nil
}

// ResolveConfigWritePath resolves the main file and its parent directories
// before a helper with a different working directory receives the request.
func ResolveConfigWritePath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	target, err := atomicWriteTarget(path)
	if err != nil {
		return "", err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(target))
	if err != nil {
		return "", fmt.Errorf("resolve config directory: %w", err)
	}
	return filepath.Join(dir, filepath.Base(target)), nil
}

var configWriter atomic.Pointer[func(SignedConfig) error]

// SetConfigWriter routes every signed config write through fn; nil restores
// the direct write. A sandboxed daemon that cannot write the config's
// directory hands its saves to a helper that can.
func SetConfigWriter(fn func(SignedConfig) error) {
	if fn == nil {
		configWriter.Store(nil)
		return
	}
	configWriter.Store(&fn)
}

func writeConfig(c SignedConfig) error {
	if fn := configWriter.Load(); fn != nil {
		return (*fn)(c)
	}
	return WriteSignedConfig(c)
}

// keepPreviousConfig copies the current file to <path>.bak before it is
// replaced, so a bad edit from the UI, a rehash or the installer can be put
// back by hand. A missing file (first install) leaves no backup, and an
// unchanged file keeps the backup it already has.
func keepPreviousConfig(path string, next []byte) error {
	// Legacy paths can be symlinks into /etc/csm. The service can write the
	// resolved directory, but not necessarily the directory holding the link.
	var err error
	path, err = atomicWriteTarget(path)
	if err != nil {
		return err
	}
	current, err := os.ReadFile(path) // #nosec G304 -- operator-configured config path.
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read previous config: %w", err)
	}
	if bytes.Equal(current, next) {
		return nil
	}
	return atomicWriteFile(path+".bak", current, 0o600)
}

// SignConfigFilePreserving signs path in place without re-marshaling the
// config. It updates only the operator-owned main config file, but folds the
// conf.d fragments under confDir into integrity.confd_hash so a later edit to
// any fragment is detected by Verify.
func SignConfigFilePreserving(path, confDir, binaryHash string) (configHash, confdHash string, err error) {
	cfg, err := SignConfigFilePreservingSnapshot(path, confDir, binaryHash)
	if err != nil {
		return "", "", err
	}
	return cfg.Integrity.ConfigHash, cfg.Integrity.ConfdHash, nil
}

// SignConfigFilePreservingSnapshot signs path and returns the decoded main
// config whose conf.d exemption policy selected the new ConfdHash. Callers
// that mirror the new integrity metadata into a running config must carry
// ConfD from this same snapshot so later Verify calls use the matching list.
func SignConfigFilePreservingSnapshot(path, confDir, binaryHash string) (*config.Config, error) {
	// #nosec G304 -- operator-configured config path.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg, err := decodeForSigning(data)
	if err != nil {
		return nil, err
	}
	cfg.ConfigFile = path
	cfg.ConfigDir = confDir
	if err := SignAndSavePreserving(path, confDir, data, cfg, binaryHash); err != nil {
		return nil, err
	}
	return cfg, nil
}

// stripIntegrityBlock removes the top-level `integrity:` mapping and
// its indented children from s, then returns the remaining text.
// Used both by SignAndSavePreserving's drift guard and by tests, so
// both compare using the same definition of "outside the integrity
// block".
func stripIntegrityBlock(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	inIntegrity := false
	for _, line := range lines {
		if strings.HasPrefix(line, "integrity:") {
			inIntegrity = true
			continue
		}
		if inIntegrity {
			if strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "\t") || line == "" {
				continue
			}
			inIntegrity = false
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// decodeForSigning decodes config bytes this package signs or compares.
// Signing never uses runtime secrets, so a secret named by a *_env key may be
// unset here (rehash runs from package scripts without the service
// environment). Callers that act on the config load it fail-closed first.
func decodeForSigning(data []byte) (*config.Config, error) {
	return config.LoadBytesWithOptions(data, config.LoadOptions{AllowUnsetSecretEnv: true})
}
