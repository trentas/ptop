package bpf

import (
	"encoding/binary"
	"testing"
	"time"
)

func nodeRecordBytes(kind NodeKind, path string) []byte {
	b := make([]byte, nodeFixedSize+nodePathLen)
	le := binary.LittleEndian
	le.PutUint64(b[0:], uint64(5*time.Second))
	le.PutUint64(b[8:], 77)
	le.PutUint32(b[16:], uint32(kind))
	le.PutUint32(b[20:], 10)
	le.PutUint32(b[24:], 9)
	le.PutUint32(b[28:], 1000)
	copy(b[32:48], "sh")
	copy(b[48:64], "containerd-shim")
	if path != "" {
		le.PutUint32(b[148:], uint32(copy(b[nodeFixedPath:], path+"\x00")))
	}
	return b
}

func TestParseNodeRecord(t *testing.T) {
	le := binary.LittleEndian

	b := nodeRecordBytes(NodeExec, "/bin/sh")
	le.PutUint64(b[64:], uint64(1_700_000_000_000_000_005))
	le.PutUint64(b[72:], uint64(3*time.Second))
	le.PutUint32(b[96:], 7)
	le.PutUint32(b[100:], 1)
	le.PutUint32(b[144:], nodeFlagTTY|nodeFlagUnlinked|nodeFlagPathCut)
	r, err := parseNodeRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	want := NodeRecord{
		Boot: 5 * time.Second, Kind: NodeExec, CgroupID: 77, PID: 10, PPID: 9, UID: 1000,
		Comm: "sh", ParentComm: "containerd-shim", Path: "/bin/sh", PathCut: true, TTY: true, Unlinked: true,
		NamespacePID: 7, NamespaceBoot: 3 * time.Second, FileChanged: time.Unix(0, 1_700_000_000_000_000_005),
	}
	if r != want {
		t.Errorf("exec:\n got %+v\nwant %+v", r, want)
	}

	// In the host's namespace the record's pid is no answer.
	le.PutUint32(b[100:], 0)
	if r, _ = parseNodeRecord(b); r.NamespacePID != 0 || r.NamespaceBoot != 0 {
		t.Errorf("host namespace: pid %d, started %v; want neither", r.NamespacePID, r.NamespaceBoot)
	}

	b = nodeRecordBytes(NodeConnect, "")
	le.PutUint32(b[96:], 2)
	le.PutUint32(b[100:], 0)
	le.PutUint32(b[104:], 443)
	copy(b[112:], []byte{10, 0, 0, 1})
	copy(b[128:], []byte{192, 0, 2, 9})
	if r, _ = parseNodeRecord(b); r.Local.String() != "10.0.0.1:0" || r.Remote.String() != "192.0.2.9:443" {
		t.Errorf("v4: %s -> %s", r.Local, r.Remote)
	}
	le.PutUint32(b[96:], 10)
	copy(b[128:], []byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	if r, _ = parseNodeRecord(b); r.Remote.String() != "[2001:db8::1]:443" {
		t.Errorf("v6: %s", r.Remote)
	}
	copy(b[128:], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 9})
	if r, _ = parseNodeRecord(b); r.Remote.String() != "192.0.2.9:443" {
		t.Errorf("v4 in v6: %s", r.Remote)
	}

	b = nodeRecordBytes(NodeCred, "")
	le.PutUint64(b[64:], 1)
	le.PutUint64(b[72:], 2)
	for i, v := range []uint32{3, 4, 5, 6} {
		le.PutUint32(b[96+4*i:], v)
	}
	le.PutUint32(b[144:], nodeFlagChildNS)
	r, _ = parseNodeRecord(b)
	if (r.Old != NodeCreds{3, 4, 1} || r.New != NodeCreds{5, 6, 2} || !r.ChildUserNS) {
		t.Errorf("cred: %+v -> %+v, child %v", r.Old, r.New, r.ChildUserNS)
	}
}

func TestParseNodeRecordRefusesTornRecords(t *testing.T) {
	b := nodeRecordBytes(NodeExec, "/bin/sh")
	if _, err := parseNodeRecord(b[:nodeFixedSize-1]); err == nil {
		t.Error("a record cut in its fixed part was read")
	}
	if _, err := parseNodeRecord(b[:nodeFixedSize+3]); err == nil {
		t.Error("a record cut in its path was read")
	}
	binary.LittleEndian.PutUint32(b[148:], nodePathLen+1)
	if _, err := parseNodeRecord(b); err == nil {
		t.Error("a path longer than the program writes was read")
	}
}

func TestParseNodeConfigReplaced(t *testing.T) {
	dirs := func(names ...string) []byte {
		b := nodeRecordBytes(NodeConfigReplaced, "")
		binary.LittleEndian.PutUint64(b[64:], 253<<20|7)
		for i, n := range names {
			copy(b[nodeFixedPath+i*nodeConfigName:], n+"\x00left over")
		}
		binary.LittleEndian.PutUint32(b[148:], uint32(len(names)*nodeConfigName))
		return b
	}
	for want, b := range map[string][]byte{
		"/": dirs(), // the root of a Secret's own filesystem
		"/pods/u-1/volumes/kubernetes.io~configmap/app": dirs("app", "kubernetes.io~configmap", "volumes", "u-1", "pods"),
	} {
		r, err := parseNodeRecord(b)
		if err != nil || r.Path != want || r.Device.String() != "253:7" || r.PID != 10 {
			t.Errorf("%+v, %v; want %s on 253:7", r, err, want)
		}
	}
}
