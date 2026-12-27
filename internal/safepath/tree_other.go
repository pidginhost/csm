//go:build !linux

package safepath

import "errors"

type treeState struct{}

var errTreeUnsupported = errors.New("moving a directory between filesystems needs Linux")

func (t *TreeCopy) Measure(*Dir, string) (int64, error) { return 0, errTreeUnsupported }

func (t *TreeCopy) Copy(*Dir, string, *Dir, string) error { return errTreeUnsupported }

func (t *TreeCopy) Remove(*Dir, string) (int, error) { return 0, errTreeUnsupported }

func (t *TreeCopy) OutsideLinks() int { return 0 }

func (t *TreeCopy) NotKept() string { return "" }

func (t *TreeCopy) Missed() int { return 0 }

// SameMount leaves the answer to the rename.
func (d *Dir) SameMount(*Dir) bool { return true }

func (d *Dir) SyncTree(string) error { return errTreeUnsupported }

func (d *Dir) TrackTree(string) (*TreeCopy, error) { return nil, errTreeUnsupported }
