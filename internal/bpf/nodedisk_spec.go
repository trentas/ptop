package bpf

import "time"

// Who writes to the machine's disks (#240), as programs/nodedisk.bpf.c counts it.
// Build-tag-free: internal/node reads it in both builds.

// NodeDiskWrite is the pages of one file, or of the files of one place that had no
// row of their own, that one cgroup made dirty in an interval.
type NodeDiskWrite struct {
	Interval    time.Duration // when it began, on CLOCK_BOOTTIME
	CgroupID    uint64
	Device      NodeDevice
	First, Last time.Duration
	Bytes       uint64
	// Sampled is the part of Bytes that a sixteenth of it was seen of.
	Sampled uint64
	// Blocks: the device's own blocks, of no file. It has none of what follows.
	Blocks bool
	// Place is the file's directory, or the one above it that is eight below the
	// filesystem's root, within the filesystem. "": not known.
	Place    string
	PlaceCut bool
	// File is its path within the filesystem. "": it is of several files, or it had
	// too little written to be named.
	File    string
	FileCut bool
	Several bool
}

// NodeDiskNamed is what a file has to have written to it in an interval to be named,
// in pages.
const NodeDiskNamed = 64

const (
	nodeDiskFile   = 0
	nodeDiskBlocks = 1
	nodeDiskRest   = 2
	nodeDiskPlace  = 3
)

// nodeDiskTripNs is what a page pays past the timed mean of the program, as
// nodeSyscallTripNs.
const nodeDiskTripNs = 8

// These mirror struct disk_key, struct disk_val and struct disk_name.
type nodeDiskKey struct {
	CgroupID, Ino        uint64
	Dev, Gen, Slot, Kind uint32
}
type nodeDiskVal struct {
	Pages, Sampled, First, Last, Place uint64
	PlaceGen, Named                    uint32
}
type nodeDiskName struct {
	Len, Cut uint32
	Path     [512]byte
}

func (n *nodeDiskName) path() (string, bool) {
	return string(n.Path[:min(int(n.Len), len(n.Path))]), n.Cut != 0
}

// write is a row on NodeDiskWrite's terms. name looks a path up.
func (k nodeDiskKey) write(v nodeDiskVal, every time.Duration, page uint64, name func(nodeDiskKey) (string, bool)) NodeDiskWrite {
	w := NodeDiskWrite{
		Interval: time.Duration(k.Slot) * every, CgroupID: k.CgroupID, Device: NodeDevice(k.Dev),
		First: time.Duration(v.First), Last: time.Duration(v.Last), Bytes: v.Pages * page, Sampled: v.Sampled * page,
		Blocks: k.Kind == nodeDiskBlocks, Several: k.Kind == nodeDiskRest,
	}
	if w.Blocks {
		return w
	}
	if v.Place != 0 {
		w.Place, w.PlaceCut = name(nodeDiskKey{Ino: v.Place, Dev: k.Dev, Gen: v.PlaceGen, Slot: k.Slot, Kind: nodeDiskPlace})
	}
	if v.Named != 0 && k.Kind == nodeDiskFile {
		k.CgroupID = 0
		w.File, w.FileCut = name(k)
	}
	return w
}
