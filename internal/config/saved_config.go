package config

import (
	"crypto/sha256"
	"fmt"
)

// SavedConfig reads the files once for a polled view of the settings. The
// cache key covers exactly the bytes the loader will parse, even if a save
// replaces a file between the read and the merge. Only the key and the
// requested settings should be retained, never the loader or the full config.
func SavedConfig(path, dir string) (key string, load func() (*Config, error), err error) {
	main, err := readMainConfig(path)
	if err != nil {
		return "", nil, err
	}
	files, err := confDirFragmentFiles(dir)
	if err != nil {
		return "", nil, err
	}
	h := sha256.New()
	fmt.Fprintf(h, "%d:", len(main))
	h.Write(main)
	for _, f := range files {
		fmt.Fprintf(h, "%d:", len(f.data))
		h.Write(f.data)
	}
	return string(h.Sum(nil)), func() (*Config, error) {
		data, err := mergeBytesWithDir(main, path, func() ([]confFragment, error) { return confFragments(files) }, nil)
		if err != nil {
			return nil, err
		}
		return LoadBytes(data)
	}, nil
}
