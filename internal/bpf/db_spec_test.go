package bpf

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"
)

func TestPastLanding(t *testing.T) {
	endbr := []byte{0xf3, 0x0f, 0x1e, 0xfa}
	for name, c := range map[string]struct {
		code []byte
		at   uint64
		push bool
	}{
		"endbr64, push rbp":   {append(endbr[:4:4], 0x55, 0x48), 4, true},
		"push r14":            {[]byte{0x41, 0x56, 0x41, 0x54, 0x55, 0x53}, 0, true},
		"endbr64, push r14":   {append(endbr[:4:4], 0x41, 0x56), 4, true},
		"endbr64, sub rsp":    {append(endbr[:4:4], 0x48, 0x83), 4, false},
		"pop r8, no push":     {[]byte{0x41, 0x58, 0, 0, 0, 0}, 0, false},
		"past the file's end": {[]byte{0x55}, 0, false},
	} {
		const before = 7
		at, push := pastLanding(bytes.NewReader(append(make([]byte, before), c.code...)), before)
		if at != before+c.at || push != c.push {
			t.Errorf("%s: %d, %v; want %d, %v", name, at-before, push, c.at, c.push)
		}
	}
	if !(&DBServer{sites: []dbSite{{push: true}, {push: true}}}).OnPush() || (&DBServer{sites: []dbSite{{push: true}, {}}}).OnPush() {
		t.Error("a server is on pushes when every site is")
	}
}

func TestParseDBRecord(t *testing.T) {
	le := binary.LittleEndian
	head := func(kind uint32, tail ...uint32) []byte {
		b := le.AppendUint64(le.AppendUint32(le.AppendUint32(le.AppendUint32(le.AppendUint32(nil, kind), 10), 11), 5), 0xabc)
		for _, v := range tail {
			b = le.AppendUint32(b, v)
		}
		return b
	}
	var r DBRecord
	if err := ParseDBRecord(append(head(DBRecordText, 8, 1), "select 1junk"...), &r); err != nil || string(r.Text) != "select 1" || !r.TextRead || !r.Cut ||
		r.TGID != 10 || r.TID != 11 || r.Seq != 5 || r.Stmt != 0xabc {
		t.Errorf("a text: %+v, %v", r, err)
	}
	for name, n := range map[string]uint32{"a text that could not be read": 0xfffffff2, "one longer than its record": 9} {
		if err := ParseDBRecord(append(head(DBRecordPrepared, n, 0), "select 1"...), &r); err != nil || r.TextRead || r.Text != nil {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
	}
	end := head(DBRecordEnd)
	for _, v := range []uint64{100, 900, 30} {
		end = le.AppendUint64(end, v)
	}
	end = le.AppendUint32(le.AppendUint32(end, 2), 0)
	for i := range 8 {
		k, n, ns := uint32(0), uint32(0), uint64(0)
		if i == 1 || i == 3 { // the empty ones are nobody's
			k, n, ns = 0x0300+uint32(i), 4, 50
		}
		end = le.AppendUint64(le.AppendUint32(le.AppendUint32(end, k), n), ns)
	}
	want := []DBWait{{0x0301, 4, 50}, {0x0303, 4, 50}}
	for range 2 { // the waits of the one before are gone
		if err := ParseDBRecord(end, &r); err != nil || r.StartNs != 100 || r.EndNs != 900 || r.RunqNs != 30 || r.WaitsLost != 2 || !reflect.DeepEqual(r.Waits, want) {
			t.Errorf("an end: %+v, %v", r, err)
		}
	}
	for name, raw := range map[string][]byte{"nothing": nil, "an end cut short": end[:len(end)-1], "a kind there is not": head(9, 0, 0)} {
		if ParseDBRecord(raw, &r) == nil {
			t.Errorf("%s was read", name)
		}
	}
	if class, event, ok := DBWaitKey(0x0601).Server(); class != 6 || event != 1 || !ok {
		t.Error("a wait the server names")
	}
	if _, _, ok := DBWaitKey(OffCPUClassified | 35).Server(); ok {
		t.Error("the kernel's class is not the server's")
	}
}
