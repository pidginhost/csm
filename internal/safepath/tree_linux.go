//go:build linux

package safepath

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Tests replace these to refuse what the service sandbox or another filesystem
// refuses, and to fail like a disk.
var (
	fchmodat       = unix.Fchmodat
	symlinkat      = unix.Symlinkat
	truncateFile   = (*os.File).Truncate
	syncFilesystem = unix.Syncfs
	fileWriteError = func(fd int) error {
		return unix.SyncFileRange(fd, 0, 0, unix.SYNC_FILE_RANGE_WAIT_BEFORE)
	}
)

// Each level holds two descriptors open.
const maxTreeDepth = 256

type treeState struct {
	root    *treeNode
	dstRoot *Dir
	links   map[treeInode]*linkedFile
	pass    int
	entries int
	bytes   int64 // Allocated in the source, including files already copied.
	written int64 // Data extents copied during this pass.
	mount   string
	missed  int
}

// treeNode records one copied entry. Nodes instead of path strings keep the
// memory of a deep tree with long names small.
type treeNode struct {
	parent  *treeNode
	name    string
	st      syscall.Stat_t
	pass    int // The last pass that found the copy to match the source.
	lost    lostAttr
	entries map[string]*treeNode // Set for a directory only.
}

type treeInode struct{ dev, ino uint64 }

// linkedFile is a source file with several names, copied once.
type linkedFile struct {
	st          syscall.Stat_t
	node        *treeNode
	saved       treeInode
	pass        int
	names       uint64           // Names found inside the tree in this pass.
	afterUnlink syscall.Timespec // Change time after removing a copied name.
}

type lostAttr uint8

const (
	lostSpecialBits lostAttr = 1 << iota
	lostXattrs
)

// Measure checks the limits without copying and returns the bytes on disk.
func (t *TreeCopy) Measure(src *Dir, name string) (int64, error) {
	t.start()
	err := t.copyDir(src, name, nil, "", nil, 0)
	return t.bytes, err
}

// TrackTree records a private copy before publication. On rollback Remove
// can then distinguish the published entries from later writes.
func (d *Dir) TrackTree(name string) (*TreeCopy, error) {
	t := &TreeCopy{}
	t.start()
	t.root = &treeNode{}
	if err := t.copyDir(d, name, nil, "", t.root, 0); err != nil {
		return nil, err
	}
	if t.missed != 0 {
		return nil, fmt.Errorf("could not record %d entries for rollback", t.missed)
	}
	return t, nil
}

// Copy brings dstName up to date with the directory srcName. Both parents are
// pinned, and only the caller may be able to write below dst. The copy is not
// on disk before SyncTree: a sync per file would let an account keep its
// directory online with many small files.
func (t *TreeCopy) Copy(src *Dir, srcName string, dst *Dir, dstName string) error {
	t.start()
	if t.root == nil {
		t.root = &treeNode{}
	}
	defer func() {
		if t.dstRoot != nil {
			_ = t.dstRoot.Close()
			t.dstRoot = nil
		}
	}()
	return t.copyDir(src, srcName, dst, dstName, t.root, 0)
}

func (t *TreeCopy) start() {
	t.pass++
	t.entries, t.bytes, t.written, t.mount, t.missed = 0, 0, 0, "", 0
	if t.links == nil {
		t.links = map[treeInode]*linkedFile{}
	}
}

// Without dst, measure the tree and, when node is set, record it for rollback.
func (t *TreeCopy) copyDir(src *Dir, name string, dst *Dir, dstName string, node *treeNode, depth int) error {
	if depth > maxTreeDepth {
		return fmt.Errorf("%w: more than %d levels", ErrTreeLimit, maxTreeDepth)
	}
	from, err := src.openChild(name)
	if err != nil {
		return treeSourceError{err}
	}
	defer func() { _ = from.Close() }()
	info, err := from.Info()
	if err != nil {
		return treeSourceError{err}
	}
	if err = t.checkMount(from); err != nil {
		return err
	}
	var to *Dir
	if dst != nil {
		if node.entries == nil {
			err = unix.Mkdirat(fileFD(dst.file), dstName, 0700)
			runtime.KeepAlive(dst)
			if err != nil {
				return &os.PathError{Op: "mkdirat", Path: dstName, Err: err}
			}
			node.entries = map[string]*treeNode{}
		}
		if to, err = dst.openChild(dstName); err != nil {
			return err
		}
		defer func() { _ = to.Close() }()
		if depth == 0 {
			if t.dstRoot, err = to.Walk("."); err != nil {
				return err
			}
		}
	}
	if dst == nil && node != nil {
		node.entries = make(map[string]*treeNode)
		node.st, node.pass = *info.Sys().(*syscall.Stat_t), t.pass
	}
	names, err := from.names(t.MaxEntries)
	if err != nil {
		return err
	}
	for _, entry := range names {
		if err = t.copyEntry(from, entry, to, node, depth); err != nil {
			return err
		}
	}
	if dst == nil {
		return nil
	}
	// Only the final pass describes what a restore may put back. A name
	// can disappear, or become unreadable, between the two passes.
	for entry, child := range node.entries {
		if child.pass != t.pass {
			if err = to.RemoveAll(entry); err != nil {
				return err
			}
			delete(node.entries, entry)
		}
	}
	st := *info.Sys().(*syscall.Stat_t)
	if node.lost, err = copyAttrs(from, ".", dst, dstName, st); err != nil {
		return err
	}
	node.st, node.pass = st, t.pass
	return nil
}

func (t *TreeCopy) copyEntry(from *Dir, name string, to *Dir, parent *treeNode, depth int) error {
	info, err := from.Lstat(name)
	if err != nil {
		return t.skipMissing(treeSourceError{err})
	}
	t.entries++
	if t.MaxEntries > 0 && t.entries > t.MaxEntries {
		return fmt.Errorf("%w: more than %d entries", ErrTreeLimit, t.MaxEntries)
	}
	st := *info.Sys().(*syscall.Stat_t)
	var linked *linkedFile
	if !info.IsDir() && st.Nlink > 1 {
		linked = t.countLink(st)
	}
	if !info.IsDir() && (linked == nil || linked.names == 1) {
		t.bytes += st.Blocks * 512
		if err = t.checkBytes(t.bytes); err != nil {
			return err
		}
	}
	if to == nil {
		var child *treeNode
		if parent != nil {
			child = &treeNode{st: st, pass: t.pass}
			parent.entries[name] = child
		}
		if info.IsDir() {
			return t.skipMissing(t.copyDir(from, name, nil, "", child, depth+1))
		}
		return nil
	}

	node := parent.entries[name]
	if info.IsDir() {
		if node == nil || node.entries == nil {
			if node, err = parent.replace(name, to); err != nil {
				return err
			}
		}
		return t.leaveOut(parent, name, to, t.copyDir(from, name, to, name, node, depth+1))
	}
	if node != nil && node.entries == nil && sameEntry(node.st, st) {
		node.pass = t.pass
		return nil
	}
	return t.leaveOut(parent, name, to, t.copyOther(from, name, to, parent, st, linked))
}

// copyOther copies anything but a directory. The source is opened before an
// older copy goes.
func (t *TreeCopy) copyOther(from *Dir, name string, to *Dir, parent *treeNode, st syscall.Stat_t, linked *linkedFile) error {
	var in *os.File
	var target string
	var err error
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		if target, err = from.Readlink(name); err != nil {
			return treeSourceError{err}
		}
	case unix.S_IFREG:
		if in, err = from.OpenFile(name, os.O_RDONLY, 0); err != nil {
			return treeSourceError{err}
		}
		defer func() { _ = in.Close() }()
		info, statErr := in.Stat()
		if statErr != nil {
			return treeSourceError{statErr}
		}
		opened := *info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || opened.Dev != st.Dev || opened.Ino != st.Ino {
			return treeSourceError{errors.New("source entry was replaced")}
		}
		st = opened
	}
	node, err := parent.replace(name, to)
	if err != nil {
		return err
	}
	node.st = st

	if linked != nil && linked.node.attached() && sameEntry(linked.st, st) && t.link(linked, to, name) {
		node.lost, node.pass = linked.node.lost, t.pass
		return nil
	}
	if in != nil {
		out, createErr := to.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if createErr != nil {
			return createErr
		}
		err = t.copyData(out, in, st.Size)
		if err == nil {
			node.lost, err = copyAttrs(from, name, to, name, st)
		}
		if err = errors.Join(err, out.Close()); err != nil {
			return err
		}
	} else {
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			err = symlinkat(target, fileFD(to.file), name)
		} else {
			// A pipe or socket is only a name. It must not keep the rest online.
			err = unix.Mknodat(fileFD(to.file), name, st.Mode&unix.S_IFMT|0600, int(st.Rdev)) // #nosec G115 -- the kernel reported this device number.
		}
		runtime.KeepAlive(to)
		if err != nil {
			return &os.PathError{Op: "create", Path: name, Err: err}
		}
		if node.lost, err = copyAttrs(from, name, to, name, st); err != nil {
			return err
		}
	}
	if linked != nil {
		saved, statErr := to.Lstat(name)
		if statErr != nil {
			return statErr
		}
		linked.st, linked.node, linked.saved = st, node, inodeOf(*saved.Sys().(*syscall.Stat_t))
	}
	node.pass = t.pass
	return nil
}

// Holes stay holes. Otherwise a sparse file that takes no space in the
// account would put any directory over the limit.
func (t *TreeCopy) copyData(out, in *os.File, size int64) error {
	// First, because the filesystem of the copy can refuse a file this large.
	if err := truncateFile(out, size); err != nil {
		return err
	}
	for at := int64(0); at < size; {
		start, err := in.Seek(at, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) || err == nil && start >= size {
			break
		}
		if err != nil {
			return err
		}
		end, err := in.Seek(start, unix.SEEK_HOLE)
		if err != nil {
			return err
		}
		length := min(end, size) - start
		t.written += length
		if err = t.checkBytes(t.written); err != nil {
			return err
		}
		if _, err = in.Seek(start, io.SeekStart); err != nil {
			return err
		}
		if _, err = out.Seek(start, io.SeekStart); err != nil {
			return err
		}
		n, err := io.Copy(out, io.LimitReader(in, length))
		if err != nil {
			return err
		}
		if n == 0 {
			break // The file became shorter. The next pass or Remove sees that.
		}
		at = start + n
	}
	return nil
}

func (t *TreeCopy) checkBytes(n int64) error {
	if t.MaxBytes > 0 && n > t.MaxBytes {
		return fmt.Errorf("%w: more than %d MiB", ErrTreeLimit, t.MaxBytes>>20)
	}
	return nil
}

func (t *TreeCopy) countLink(st syscall.Stat_t) *linkedFile {
	linked := t.links[inodeOf(st)]
	if linked == nil {
		linked = &linkedFile{}
		t.links[inodeOf(st)] = linked
	}
	if linked.pass != t.pass {
		linked.pass, linked.names = t.pass, 0
	}
	linked.names++
	return linked
}

// link gives an existing copy one more name. Any doubt about what the name
// leads to means an independent copy.
func (t *TreeCopy) link(linked *linkedFile, to *Dir, name string) bool {
	dir, err := t.dstRoot.Walk(filepath.Dir(linked.node.path()))
	if err != nil {
		return false
	}
	defer func() { _ = dir.Close() }()
	err = unix.Linkat(fileFD(dir.file), linked.node.name, fileFD(to.file), name, 0)
	runtime.KeepAlive(dir)
	runtime.KeepAlive(to)
	if err != nil {
		return false
	}
	info, err := to.Lstat(name)
	if err == nil && inodeOf(*info.Sys().(*syscall.Stat_t)) == linked.saved {
		return true
	}
	_ = to.Remove(name)
	return false
}

func (t *TreeCopy) checkMount(dir *Dir) error {
	mount, err := dir.mountID()
	if err != nil {
		return err
	}
	if t.mount == "" {
		t.mount = mount
	}
	if mount != t.mount {
		return ErrTreeMount
	}
	return nil
}

// SameMount reports whether a rename between d and other can work. A bind
// mount has the same device number, so only the mount ID tells.
func (d *Dir) SameMount(other *Dir) bool {
	mount, err := d.mountID()
	otherMount, otherErr := other.mountID()
	return err != nil || otherErr != nil || mount == otherMount
}

func (d *Dir) mountID() (string, error) {
	data, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fileFD(d.file)))
	runtime.KeepAlive(d)
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(data)) {
		if id, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			return strings.TrimSpace(id), nil
		}
	}
	return "", errors.New("the kernel does not report the mount of a directory")
}

// copyAttrs applies owner, ACLs and other extended attributes, mode and times
// to dstName, which only the caller can reach. A quarantine must not fail
// over an attribute the account chose, so some losses are only reported.
func copyAttrs(src *Dir, srcName string, dst *Dir, dstName string, st syscall.Stat_t) (lostAttr, error) {
	fd := fileFD(dst.file)
	defer runtime.KeepAlive(dst)
	defer runtime.KeepAlive(src)
	fail := func(op string, err error) (lostAttr, error) {
		return 0, &os.PathError{Op: op, Path: dstName, Err: err}
	}
	if err := unix.Fchownat(fd, dstName, int(st.Uid), int(st.Gid), unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fail("fchownat", err)
	}
	mode := st.Mode & 07777
	var lost lostAttr
	from := fmt.Sprintf("/proc/self/fd/%d/%s", fileFD(src.file), srcName)
	to := fmt.Sprintf("/proc/self/fd/%d/%s", fd, dstName)
	// Directories are reused across passes. Drop account attributes from
	// the previous copy before applying the current ones.
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		old, err := readXattr(func(buf []byte) (int, error) { return unix.Llistxattr(to, buf) })
		if err != nil && !errors.Is(err, unix.ENOTSUP) {
			return fail("listxattr", err)
		}
		for attr := range strings.SplitSeq(string(old), "\x00") {
			if strings.HasPrefix(attr, "user.") {
				if err := unix.Lremovexattr(to, attr); err != nil {
					return fail("removexattr", err)
				}
			}
		}
	}
	// A parent with a default ACL has already given the copy entries.
	_ = unix.Lremovexattr(to, "system.posix_acl_access")
	_ = unix.Lremovexattr(to, "system.posix_acl_default")
	names, err := readXattr(func(buf []byte) (int, error) { return unix.Llistxattr(from, buf) })
	if err != nil && !errors.Is(err, unix.ENOTSUP) {
		lost |= lostXattrs
	}
	for _, name := range strings.Split(strings.TrimSuffix(string(names), "\x00"), "\x00") {
		if name == "" {
			continue
		}
		value, err := readXattr(func(buf []byte) (int, error) { return unix.Lgetxattr(from, name, buf) })
		if err == nil {
			err = unix.Lsetxattr(to, name, value, 0)
		}
		if err != nil {
			lost |= lostXattrs
			if name == "system.posix_acl_access" {
				// Without the ACL these bits would open the file to the group.
				mode &^= 0070
			}
		}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFLNK {
		err := fchmodat(fd, dstName, mode, 0)
		// The service sandbox refuses these two bits.
		if special := uint32(unix.S_ISUID | unix.S_ISGID); errors.Is(err, unix.EPERM) && mode&special != 0 {
			lost |= lostSpecialBits
			err = fchmodat(fd, dstName, mode&^special, 0)
		}
		if err != nil {
			return fail("fchmodat", err)
		}
	}
	times := []unix.Timespec{
		{Sec: st.Atim.Sec, Nsec: st.Atim.Nsec},
		{Sec: st.Mtim.Sec, Nsec: st.Mtim.Nsec},
	}
	if err := unix.UtimesNanoAt(fd, dstName, times, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fail("utimensat", err)
	}
	return lost, nil
}

// readXattr uses the kernel's own limit for a list and for a value.
func readXattr(read func([]byte) (int, error)) ([]byte, error) {
	size, err := read(nil)
	if err != nil || size == 0 {
		return nil, err
	}
	buf := make([]byte, 64<<10)
	size, err = read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:size], nil
}

// Remove deletes the entries below name that the last Copy found unchanged,
// and then name. It returns how many stay because they have no current copy
// or could not be deleted, with the first deletion error.
func (t *TreeCopy) Remove(dir *Dir, name string) (int, error) {
	return t.removeCopied(dir, name, t.root)
}

func (t *TreeCopy) removeCopied(dir *Dir, name string, node *treeNode) (int, error) {
	info, err := dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 1, err
	}
	st := *info.Sys().(*syscall.Stat_t)
	if node == nil || node.pass != t.pass {
		return 1, nil
	}
	if !info.IsDir() {
		want := node.st
		linked := t.links[inodeOf(want)]
		if linked != nil && linked.afterUnlink != (syscall.Timespec{}) {
			want.Ctim = linked.afterUnlink
		}
		if node.entries != nil || !sameEntry(want, st) {
			return 1, nil
		}
		// Unlink changes ctime on the other names. Only accept that exact
		// change, since even a same-size write can restore the old mtime.
		var pin *os.File
		if linked != nil && st.Nlink > 1 {
			pin, err = dir.OpenFile(name, unix.O_PATH, 0)
			if err != nil {
				return 1, err
			}
			defer func() { _ = pin.Close() }()
		}
		if err = dir.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 1, err
		}
		if pin != nil {
			after, statErr := pin.Stat()
			if statErr != nil {
				return 1, statErr
			}
			linked.afterUnlink = after.Sys().(*syscall.Stat_t).Ctim
		}
		return 0, nil
	}
	if node.entries == nil || inodeOf(node.st) != inodeOf(st) {
		return 1, nil
	}
	child, err := dir.openChild(name)
	if err != nil {
		return 1, err
	}
	defer func() { _ = child.Close() }()
	names, err := child.names(0)
	if err != nil {
		return 1, err
	}
	left := 0
	var firstErr error
	for _, entry := range names {
		n, removeErr := t.removeCopied(child, entry, node.entries[entry])
		left += n
		if firstErr == nil {
			firstErr = removeErr
		}
	}
	if left > 0 {
		return left, firstErr
	}
	if err = dir.RemoveDir(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 1, err
	}
	return 0, nil
}

// SyncTree writes name and everything below it to disk. One sync of the whole
// filesystem costs far less than one per file. Before Linux 5.8 it does not
// report a failed write, so each file is asked for that.
func (d *Dir) SyncTree(name string) error {
	err := syncFilesystem(fileFD(d.file))
	runtime.KeepAlive(d)
	if err != nil {
		return &os.PathError{Op: "syncfs", Path: name, Err: err}
	}
	return d.checkWritten(name)
}

func (d *Dir) checkWritten(name string) error {
	info, err := d.Lstat(name)
	if err != nil {
		return err
	}
	switch {
	case info.IsDir():
		child, err := d.openChild(name)
		if err != nil {
			return err
		}
		defer func() { _ = child.Close() }()
		names, err := child.names(0)
		if err != nil {
			return err
		}
		for _, entry := range names {
			if err = child.checkWritten(entry); err != nil {
				return err
			}
		}
	case info.Mode().IsRegular():
		file, err := d.OpenFile(name, os.O_RDONLY, 0)
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		if err = fileWriteError(fileFD(file)); err != nil {
			return &os.PathError{Op: "write", Path: name, Err: err}
		}
	}
	return nil
}

// OutsideLinks counts copied files that keep a name outside the directory.
func (t *TreeCopy) OutsideLinks() int {
	outside := 0
	for _, linked := range t.links {
		if linked.pass == t.pass && linked.node != nil && uint64(linked.st.Nlink) > linked.names { // #nosec G115 -- link count, never negative.
			outside++
		}
	}
	return outside
}

// NotKept describes the attributes the copy lacks, or is empty.
func (t *TreeCopy) NotKept() string {
	bits, xattrs := 0, 0
	var count func(*treeNode)
	count = func(n *treeNode) {
		if n.lost&lostSpecialBits != 0 {
			bits++
		}
		if n.lost&lostXattrs != 0 {
			xattrs++
		}
		for _, child := range n.entries {
			count(child)
		}
	}
	if t.root != nil {
		count(t.root)
	}
	var parts []string
	if bits > 0 {
		parts = append(parts, fmt.Sprintf("setuid or setgid permission on %d entries", bits))
	}
	if xattrs > 0 {
		parts = append(parts, fmt.Sprintf("extended attributes on %d entries", xattrs))
	}
	return strings.Join(parts, ", ")
}

// Missed counts the source entries the last Copy left out.
func (t *TreeCopy) Missed() int { return t.missed }

// replace deletes an older copy of name and starts a new record for it.
func (n *treeNode) replace(name string, to *Dir) (*treeNode, error) {
	if n.entries[name] != nil {
		if err := to.RemoveAll(name); err != nil {
			return nil, err
		}
	}
	node := &treeNode{parent: n, name: name}
	n.entries[name] = node
	return node, nil
}

// attached reports whether the copy of n still exists.
func (n *treeNode) attached() bool {
	if n == nil {
		return false
	}
	for ; n.parent != nil; n = n.parent {
		if n.parent.entries[n.name] != n {
			return false
		}
	}
	return true
}

func (n *treeNode) path() string {
	if n.parent == nil {
		return "."
	}
	return filepath.Join(n.parent.path(), n.name)
}

func inodeOf(st syscall.Stat_t) treeInode { return treeInode{st.Dev, st.Ino} }

// sameEntry reports whether the source is still the version that was copied.
func sameEntry(was, now syscall.Stat_t) bool {
	now.Atim, now.Blocks, now.Nlink = was.Atim, was.Blocks, was.Nlink
	return was == now
}

// leaveOut skips an entry that the account changed or holds back, or that the
// filesystem of the copy cannot hold. The account chooses both.
func (t *TreeCopy) leaveOut(parent *treeNode, name string, to *Dir, err error) error {
	var source treeSourceError
	if !unholdable(err) || errors.As(err, &source) {
		return t.skipMissing(err)
	}
	// A half-made copy must not pass for the entry.
	delete(parent.entries, name)
	if err = to.RemoveAll(name); err != nil && !unholdable(err) {
		return err
	}
	t.missed++
	return nil
}

// unholdable reports a file, link target or name over the limits of a
// filesystem.
func unholdable(err error) bool {
	return errors.Is(err, unix.EFBIG) || errors.Is(err, unix.ENAMETOOLONG) || errors.Is(err, unix.EILSEQ)
}

// skipMissing leaves out an entry that the account changed or holds back.
func (t *TreeCopy) skipMissing(err error) error {
	var source treeSourceError
	if errors.As(err, &source) {
		t.missed++
		return nil
	}
	return err
}
