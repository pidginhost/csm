package daemon

import (
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
)

type javaImageID struct {
	leaderStart uint64
	execID      uint64
}

// ExecEvent holds a decoded exec tracepoint record.
type ExecEvent struct {
	UID                      uint32
	PID                      uint32
	PPID                     uint32
	Comm                     string
	ParentComm               string
	Filename                 string
	JavaParent, RootJVMStart bool
	RootJVM, ParentJVM       javaImageID
	// ExeDev and ExeIno name the file the kernel ran as stat does. For a
	// script that is its interpreter.
	ExeDev, ExeIno uint64
	// JVMAtExec names the confirmed parent when this event enters the Java queue.
	JVMAtExec string
}

const execEventSize = 4 + 4 + 4 + 16 + 16 + 256 + 4 + 2*16 + 16

func decodeExecEvent(b []byte) (ExecEvent, error) {
	if len(b) < execEventSize {
		return ExecEvent{}, errors.New("exec event short buffer")
	}
	ev := ExecEvent{
		UID:  binary.LittleEndian.Uint32(b[0:4]),
		PID:  binary.LittleEndian.Uint32(b[4:8]),
		PPID: binary.LittleEndian.Uint32(b[8:12]),
	}
	ev.Comm = nullTerm(b[12:28])
	ev.ParentComm = nullTerm(b[28:44])
	ev.Filename = nullTerm(b[44 : 44+256])
	ev.JavaParent = binary.LittleEndian.Uint16(b[300:302]) != 0
	ev.RootJVMStart = binary.LittleEndian.Uint16(b[302:304]) != 0
	ev.RootJVM = decodeJavaImageID(b[304:320])
	ev.ParentJVM = decodeJavaImageID(b[320:336])
	ev.ExeIno = binary.LittleEndian.Uint64(b[336:344])
	dev := binary.LittleEndian.Uint32(b[344:348])
	ev.ExeDev = unix.Mkdev(dev>>20, dev&(1<<20-1))
	return ev, nil
}

func decodeJavaImageID(b []byte) javaImageID {
	return javaImageID{leaderStart: binary.LittleEndian.Uint64(b[:8]), execID: binary.LittleEndian.Uint64(b[8:16])}
}
