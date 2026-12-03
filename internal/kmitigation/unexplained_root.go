package kmitigation

// UnexplainedRoot reports root that no exec, setuid call or kernel helper
// granted. The daemon starts it after the catalog loop: its programs are
// kprobes and tracepoints, which Start does not load.
var UnexplainedRoot = Entry{
	ID:          "unexplained-root",
	CVEs:        []string{}, // status JSON keeps an array
	Summary:     "Reports processes holding root that no exec, setuid call or kernel helper granted",
	Kind:        KindDetect,
	DefaultMode: ModeDetect,
	Needs:       Needs{Ringbuf: true},
}
