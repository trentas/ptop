package collector

// IOEBPFSnapshot is what the eBPF io collector publishes every window. The
// model updates IOStats.TopFiles and IOStats.LatencyBuckets from it.
//
// TopFiles are cumulative since the probe attached. Buckets count the calls
// that finished in the window since the previous snapshot, so a consumer sums
// them to get a total. A row named IOLostPath carries the calls the kernel had
// no room to attribute to a file (#181).
type IOEBPFSnapshot struct {
	TopFiles []IOFileStats
	Buckets  []LatencyBucket
	// RingLost is cumulative since the probe attached, like TopFiles.
	RingLost IORingLost
}

// IORingLost counts the records the io probe's rings had no room for (#270).
// A reader starved of CPU lets them fill. No call's count is lost with a
// record, but a file can lose its name: its calls then read "fd=N", and
// Opens + FirstCalls bound how many files did. A lost fs event is lost, so
// the fs events undercount by FSEvents.
type IORingLost struct {
	Opens      uint64 // an open: the path that names its file
	FirstCalls uint64 // a file's first call: names one the probe saw no open for
	Closes     uint64 // a file's final counts, read from the kernel's map instead
	FSEvents   uint64 // a denial, delete or rename
}

// IOLostPath names the TopFiles row of the calls the io probe counted but could
// attribute to no file: its per-file map was full (#181). It is absent while
// there are none.
const IOLostPath = "(no file: io map full)"
