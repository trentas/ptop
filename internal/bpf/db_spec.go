package bpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// The records of db.bpf.c, and what its loader has to know of a server (#213).
// Build-tag-free, so that they are tested anywhere.

// ErrNoDatabase is a target that is no database server ptop knows, or is one of a version
// whose functions it has not been checked against. The error has its name and version.
var ErrNoDatabase = errors.New("not a database server ptop knows")

type dbUnsupported string

func (e dbUnsupported) Error() string        { return string(e) }
func (e dbUnsupported) Is(target error) bool { return target == ErrNoDatabase }

// The database servers.
const (
	DBEnginePostgreSQL = "postgresql"
	DBEngineMySQL      = "mysql"
)

// DBServer is a server's program: which it is, and where the probe goes in it.
type DBServer struct {
	Engine  string
	Version string // "17.12", "8.0.44"

	sites     []dbSite
	pgRunning uint32 // BackendState's STATE_RUNNING
	pgEvent   int64  // from where pgstat_report_activity is probed to my_wait_event_info
}

type dbSite struct {
	prog, sym string
	off       uint64 // in the file
	ret       bool
	push      bool // on a push, which the kernel runs itself
}

// OnPush tells whether every site is on one: what a hit costs (CalibrateUprobeTraps).
func (s *DBServer) OnPush() bool {
	for _, x := range s.sites {
		if !x.push {
			return false
		}
	}
	return true
}

// pgRunningState is what each version this was checked against calls a backend that runs a
// statement. 18 put STATE_STARTING before it.
var pgRunningState = map[int]uint32{15: 2, 16: 2, 17: 2, 18: 3}

// mySQLChecked is the releases whose functions take what the probe reads.
var mySQLChecked = map[string]bool{"8.0": true, "8.4": true}

const (
	pgActivity = "pgstat_report_activity"
	pgRun      = "PortalRun"
	pgEventVar = "my_wait_event_info"

	// Their C++ names have the types of what they take, so a function that takes something
	// else, as MariaDB's does, is another name.
	myDispatch = "_Z16dispatch_commandP3THDPK8COM_DATA19enum_server_command"
	myPrepare  = "_Z19mysqld_stmt_prepareP3THDPKcjP18Prepared_statement"
	myExecute  = "_Z19mysqld_stmt_executeP3THDP18Prepared_statementbmP8PS_PARAM"
	myVersion  = "server_version"
)

// dbReader is a program's file, or a byte reader over it.
type dbReader interface {
	io.ReaderAt
}

// OpenDBServer tells what server a program is. variable reads n bytes of the running
// program at an address of the file's: MySQL writes its version there when it starts.
func OpenDBServer(r dbReader, variable func(vaddr uint64, n int) ([]byte, error)) (*DBServer, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return nil, fmt.Errorf("parse the target's executable: %w", err)
	}
	at := map[string]uint64{}
	for _, table := range []func() ([]elf.Symbol, error){f.DynamicSymbols, f.Symbols} {
		syms, _ := table() // none is no error here: the names are then missing
		for _, s := range syms {
			if s.Section == elf.SHN_UNDEF {
				continue
			}
			switch s.Name {
			case pgActivity, pgRun, pgEventVar, myDispatch, myPrepare, myExecute, myVersion:
				at[s.Name] = s.Value
			}
			if strings.HasPrefix(s.Name, "_Z16dispatch_command") { // MySQL's, or of one made from it
				at["dispatch"] = s.Value
			}
		}
	}
	past := map[string]uint64{} // how far into it each function is probed
	site := func(prog, sym string, ret bool) dbSite {
		off := uint64(0)
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && at[sym] >= p.Vaddr && at[sym] < p.Vaddr+p.Filesz {
				off = at[sym] - p.Vaddr + p.Off
			}
		}
		push := false
		if off != 0 && f.Machine == elf.EM_X86_64 {
			from := off
			off, push = pastLanding(r, off)
			past[sym] = off - from
		}
		return dbSite{prog, sym, off, ret, push}
	}
	has := func(names ...string) error {
		var missing []string
		for _, n := range names {
			if at[n] == 0 {
				missing = append(missing, n)
			}
		}
		if missing != nil {
			return fmt.Errorf("the server's program has no %s", strings.Join(missing, ", "))
		}
		return nil
	}

	switch {
	case at[pgActivity] != 0 || at[pgRun] != 0:
		version := pgVersion(f)
		s := &DBServer{Engine: DBEnginePostgreSQL, Version: version}
		major, _, _ := strings.Cut(version, ".")
		n, _ := strconv.Atoi(leadingDigits(major))
		running, ok := pgRunningState[n]
		if !ok {
			return nil, dbUnsupported(fmt.Sprintf("PostgreSQL %s: the probe was checked on 15 to 18", orUnknown(version)))
		}
		if err := has(pgActivity, pgRun, pgEventVar); err != nil {
			return nil, dbUnsupported(fmt.Sprintf("PostgreSQL %s: %v", version, err))
		}
		// The run first: a statement whose start was not seen is in no count.
		s.sites = []dbSite{site("uprobe_pg_portal_run", pgRun, false), site("uprobe_pg_activity", pgActivity, false)}
		s.pgRunning, s.pgEvent = running, int64(at[pgEventVar]-at[pgActivity]-past[pgActivity])
		return s, nil
	case at["dispatch"] != 0:
		version := ""
		if v := at[myVersion]; v != 0 {
			if b, err := variable(v, 60); err == nil {
				b, _, _ = bytes.Cut(b, []byte{0})
				version = printable(b)
			}
		}
		if at[myDispatch] == 0 || strings.Contains(version, "MariaDB") {
			return nil, dbUnsupported(fmt.Sprintf("MariaDB, or another server made from MySQL's code, %s: the probe knows MySQL's own", orUnknown(version)))
		}
		series := mySQLSeries.FindString(version)
		if !mySQLChecked[series] {
			return nil, dbUnsupported(fmt.Sprintf("MySQL %s: the probe was checked on 8.0 and 8.4", orUnknown(version)))
		}
		if err := has(myPrepare, myExecute); err != nil {
			return nil, dbUnsupported(fmt.Sprintf("MySQL %s: %v", version, err))
		}
		return &DBServer{Engine: DBEngineMySQL, Version: version, sites: []dbSite{
			site("uretprobe_my_dispatch", myDispatch, true), site("uprobe_my_execute", myExecute, false),
			site("uprobe_my_prepare", myPrepare, false), site("uprobe_my_dispatch", myDispatch, false)}}, nil
	}
	return nil, ErrNoDatabase
}

var mySQLSeries = regexp.MustCompile(`^[0-9]+\.[0-9]+`)

func orUnknown(v string) string {
	if v == "" {
		return "of an unknown version"
	}
	return v
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func printable(b []byte) string {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return ""
		}
	}
	return string(b)
}

// pgVersion is what `postgres --version` prints: a constant of the program's.
func pgVersion(f *elf.File) string {
	s := f.Section(".rodata")
	if s == nil {
		return ""
	}
	b, err := s.Data()
	if err != nil {
		return ""
	}
	_, rest, ok := bytes.Cut(b, []byte("postgres (PostgreSQL) "))
	if !ok {
		return ""
	}
	v, _, _ := bytes.Cut(rest[:min(len(rest), 128)], []byte{0})
	v, _, _ = bytes.Cut(v, []byte{' '})
	return printable(bytes.TrimSpace(v))
}

// ─── The records ────────────────────────────────────────────────────────────

// The kinds of DBRecord. Mirror DB_REC_* in db.bpf.c.
const (
	DBRecordText     = 1 // the text of the statement a thread runs
	DBRecordPrepared = 2 // the text of a prepared statement
	DBRecordEnd      = 3
)

// DBWait is one kind of wait of a statement's.
type DBWait struct {
	Key   DBWaitKey
	Count uint32
	Ns    uint64
}

// DBWaitKey says what was waited on: by the server's own account, or by the kernel's.
type DBWaitKey uint32

// Server is PostgreSQL's class of wait event, and for a wait on the client which one. ok is
// false for a wait the server says nothing of.
func (k DBWaitKey) Server() (class, event uint8, ok bool) {
	return uint8(k >> 8), uint8(k), k&DBWaitKey(OffCPUClassified) == 0
}

// Kernel is the wait as the offcpu probe classes it.
func (k DBWaitKey) Kernel() OffCPUClass { return OffCPUClass(k) }

// DBRecord is one record. Text is a slice of the record it was read from.
type DBRecord struct {
	Kind      uint32
	TGID, TID uint32 // the kernel's own numbers
	Seq       uint32 // of the thread's statements
	Stmt      uint64 // a prepared statement, by its address; 0 for none

	Text     []byte
	TextRead bool
	Cut      bool // it goes on

	StartNs, EndNs uint64
	RunqNs         uint64 // preempted
	Waits          []DBWait
	WaitsLost      uint32
}

const (
	dbTextHead = 32
	dbEndSize  = 56 + 16*8
)

// ParseDBRecord reads a record into r, whose Waits it reuses.
func ParseDBRecord(raw []byte, r *DBRecord) error {
	waits := r.Waits[:0]
	*r = DBRecord{}
	if len(raw) < dbTextHead {
		return fmt.Errorf("short db record: %d bytes", len(raw))
	}
	le := binary.LittleEndian
	r.Kind, r.TGID, r.TID, r.Seq, r.Stmt = le.Uint32(raw), le.Uint32(raw[4:]), le.Uint32(raw[8:]), le.Uint32(raw[12:]), le.Uint64(raw[16:])
	switch r.Kind {
	case DBRecordText, DBRecordPrepared:
		n := int(int32(le.Uint32(raw[24:])))
		r.Cut = le.Uint32(raw[28:]) != 0
		if n >= 0 && n <= len(raw)-dbTextHead {
			r.Text, r.TextRead = raw[dbTextHead:dbTextHead+n], true
		}
	case DBRecordEnd:
		if len(raw) < dbEndSize {
			return fmt.Errorf("short db record: %d bytes", len(raw))
		}
		r.StartNs, r.EndNs, r.RunqNs, r.WaitsLost = le.Uint64(raw[24:]), le.Uint64(raw[32:]), le.Uint64(raw[40:]), le.Uint32(raw[48:])
		for at := 56; at < dbEndSize; at += 16 {
			if k := le.Uint32(raw[at:]); k != 0 {
				waits = append(waits, DBWait{DBWaitKey(k), le.Uint32(raw[at+4:]), le.Uint64(raw[at+8:])})
			}
		}
		r.Waits = waits
	default:
		return fmt.Errorf("db record of kind %d", r.Kind)
	}
	return nil
}

// DBServerCounts are the program's own counters.
type DBServerCounts struct {
	RingLost    uint64 // records the ring had no room for
	ThreadsFull uint64 // statements of a thread there was no room for
	NotRun      uint64 // prepared or bound, or refused before they ran
	Unfinished  uint64 // their thread ended in the middle
}

// pastLanding is where to probe an amd64 function that begins at off: past the ENDBR64 most
// builds begin one with. The kernel has the CPU step over that, a second trap at each hit,
// and runs the push after it by itself. The instruction changes nothing: past it the
// arguments and the return address are where they were, so a return probe can be there too.
func pastLanding(r io.ReaderAt, off uint64) (at uint64, push bool) {
	b := make([]byte, 6)
	if _, err := r.ReadAt(b, int64(off)); err != nil {
		return off, false
	}
	if bytes.HasPrefix(b, []byte{0xf3, 0x0f, 0x1e, 0xfa}) {
		off, b = off+4, b[4:]
	}
	if b[0] == 0x41 { // REX.B: r8 to r15
		b = b[1:]
	}
	return off, b[0]&0xf8 == 0x50
}
