// Command advisory-feed builds the advisory feed CSM hosts download. It only
// converts data; the CI job that runs it holds no signing key.
//
//	advisory-feed -github ghsa.tar.gz -friendsofphp fop.tar.gz -wordfence production.json -out DIR
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/signatures"
)

func main() {
	github := flag.String("github", "", "tar.gz of github/advisory-database")
	friends := flag.String("friendsofphp", "", "tar.gz of FriendsOfPHP/security-advisories")
	wordfence := flag.String("wordfence", "", "Wordfence Intelligence v3 production feed")
	out := flag.String("out", "", "output directory")
	flag.Parse()
	if err := run(*github, *friends, *wordfence, *out); err != nil {
		fmt.Fprintln(os.Stderr, "advisory-feed:", err)
		os.Exit(1)
	}
}

func run(github, friends, wordfence, out string) error {
	if out == "" {
		return fmt.Errorf("-out is required")
	}
	b := newBuilder()
	// GitHub first: its entries carry a rating, so they win over
	// FriendsOfPHP entries for the same problem.
	for _, in := range []struct {
		name, path string
		add        func(io.Reader) error
	}{{"github", github, b.addGitHub}, {"friendsofphp", friends, b.addFriendsOfPHP}, {"wordfence", wordfence, b.addWordfence}} {
		before, dropped := len(b.records), b.dropped
		f, err := os.Open(in.path)
		if err != nil {
			return fmt.Errorf("%s: %w", in.name, err)
		}
		err = in.add(f)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", in.name, err)
		}
		fmt.Printf("%s: %d advisories, %d unusable\n", in.name, len(b.records)-before, b.dropped-dropped)
	}
	feed, err := b.finish(time.Now().UTC().Truncate(time.Second))
	if err != nil {
		return err
	}
	return writeFeed(out, feed)
}

// writeFeed lays the feed out the way the mirror serves it.
func writeFeed(dir string, feed advisory.Feed) error {
	version := signatures.AdvisoryVersion(feed.Generated)
	if err := os.MkdirAll(filepath.Join(dir, version), 0o755); err != nil { // #nosec G301 -- published files.
		return err
	}
	f, err := os.Create(filepath.Join(dir, version, "advisories.json.gz")) // #nosec G304 -- operator-named output directory.
	if err != nil {
		return err
	}
	if err := advisory.WriteFeed(f, feed); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "latest"), []byte(version+"\n"), 0o644) // #nosec G306 -- published file.
}
