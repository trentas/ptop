package tui

import (
	"github.com/charmbracelet/lipgloss"
)

// renderOverviewView (F1) — segue assets/mockup.jsx → OverviewView
//
// Layout (2 colunas, ratios 2 e 1.3):
//
//	┌── CPU ──────────────┐    ┌── I/O Throughput ────┐
//	│ [sparkline]   34%   │    │ [dual sparkline]     │
//	└─────────────────────┘    │ stats line           │
//	┌── Top Syscalls ─────┐    └──────────────────────┘
//	│ epoll_wait ▇▇▇  120 │    ┌── File Descriptors ──┐
//	│ ...                 │    │ open fds          15 │
//	└─────────────────────┘    │ file/socket/pipe...  │
//	┌── Threads ──────────┐    └──────────────────────┘
//	│ ▶ main 34%          │    ┌── Network ───────────┐
//	│ ■ worker-1 mutex-A  │    │ TCP 10.0.1.5  WAIT … │
//	└─────────────────────┘    └──────────────────────┘
//	                           ┌── Memory ────────────┐
//	                           │ RSS  148 MB ...      │
//	                           └──────────────────────┘
//	                           ┌── Event Stream ──────┐
//	                           │ 12:34:56 SYS read    │
//	                           └──────────────────────┘
func renderOverviewView(m Model, w, h int) string {
	if w < minTerminalWidth || h < minContentHeight {
		return MutedStyle.Render("(terminal too small)")
	}

	leftW, rightW := splitOverviewWidth(w)

	// The CPU panel grows to fit the attribution list (#125) only when the
	// sampler has produced something, the same way the Memory panel grows for
	// the heap detail below; without it the panel keeps the mockup's compact
	// sparkline layout and the other two keep their height.
	cpuSites := m.CPUSites.fold()
	cpuRatio, syscallRatio, threadRatio := 1.0, 1.5, 1.4
	if cpuSites.WindowMs > 0 {
		cpuRatio, syscallRatio, threadRatio = 1.55, 1.25, 1.1
	}
	leftHs := splitFlex([]float64{cpuRatio, syscallRatio, threadRatio}, h)
	// And one row more for each line that says what held the target back,
	// where the panel has none to spare.
	held := m.heldLines()
	cpuRows := 5 + len(held) // the box, its title and the sparkline's two
	if cpuSites.WindowMs > 0 {
		cpuRows = leftHs[0] + len(held)
	}
	growRow(leftHs, 0, cpuRows, 5)

	// The Memory panel grows to fit the heap detail (live-heap sparkline + top
	// call sites) only when the eBPF heap collector (#53) has data; otherwise it
	// keeps the compact mockup layout and the Event Stream keeps its height.
	memRatio, evRatio := 0.65, 1.8
	if len(m.HeapStats.TopCallSites) > 0 {
		memRatio, evRatio = 1.55, 0.9
	}
	memLimit := m.memLimitLine(rightW - 2)
	rightHs := splitFlex([]float64{1.1, 0.9, 0.9, memRatio, evRatio}, h)
	if memLimit != "" {
		growRow(rightHs, 3, rightHs[3]+1, 4)
	}
	// On a short screen the shares leave a box with a title and no body.
	for i := range rightHs {
		growRow(rightHs, i, 4, 4)
	}
	growRow(rightHs, 2, 5, 4) // the connections' first row is their header

	// Coluna esquerda
	//
	// A panel whose subsystem has no source says why instead (#149). The CPU
	// and Memory panels also carry an eBPF axis of their own (hot functions,
	// heap detail), so while that one has data they keep it and mark only
	// the sourceless numbers as unmeasured.
	cpuBody := renderCPU(m.CPUHistory, held, cpuSites, m.has(srcCPU), leftW-2, leftHs[0]-3)
	if reason, none := m.noSource(srcCPU); none && cpuSites.WindowMs == 0 && len(held) == 0 {
		cpuBody = renderNoSource(reason, leftW-2, leftHs[0]-3)
	}
	cpu := Panel("CPU", cpuBody, leftW, leftHs[0])

	syscalls := Panel("Top Syscalls",
		m.orNoSource(srcSyscalls, leftW-2, leftHs[1]-3, func() string {
			return renderSyscallBars(m.SyscallCounts, m.topSyscallNames, leftW-2, leftHs[1]-3)
		}),
		leftW, leftHs[1])

	threads := Panel("Threads",
		m.orNoSource(srcThreads, leftW-2, leftHs[2]-3, func() string {
			return renderThreadList(m.Threads, leftW-2, leftHs[2]-3)
		}),
		leftW, leftHs[2])

	leftCol := lipgloss.JoinVertical(lipgloss.Left, cpu, syscalls, threads)

	// Coluna direita
	ioPanel := Panel("I/O Throughput (disk)",
		m.orNoSource(srcIOThroughput, rightW-2, rightHs[0]-3, func() string {
			return renderIOMini(m.IOStats, m.IOReadHist, m.IOWriteHist, m.ioMaxRead, m.ioMaxWrite, m.ioKnown(), m.ioPressure(), rightW-2)
		}),
		rightW, rightHs[0])

	fdPanel := Panel("File Descriptors",
		m.orNoSource(srcFDs, rightW-2, rightHs[1]-3, func() string {
			return renderFDMini(m.FDs, rightW-2)
		}),
		rightW, rightHs[1])

	netPanel := Panel(lostTitle("Network", m.connsLostNote()),
		m.orNoSource(srcNetwork, rightW-2, rightHs[2]-3, func() string {
			return renderNetBody(m, rightW-2, rightHs[2]-3)
		}),
		rightW, rightHs[2])

	memBody := renderMemMini(m.MemStats, m.HeapStats, m.HeapLiveHist, m.has(srcMemory), memLimit, rightW-2, rightHs[3]-3)
	if reason, none := m.noSource(srcMemory); none && len(m.HeapStats.TopCallSites) == 0 {
		memBody = renderNoSource(reason, rightW-2, rightHs[3]-3)
	}
	memPanel := Panel("Memory", memBody, rightW, rightHs[3])

	timelinePanel := Panel(lostTitle("Event Stream", m.procsLostNote(), m.fsEventsLostNote()),
		renderTimelineCompact(m.Timeline, rightW-2, rightHs[4]-3),
		rightW, rightHs[4])

	rightCol := lipgloss.JoinVertical(lipgloss.Left, ioPanel, fdPanel, netPanel, memPanel, timelinePanel)

	return lipgloss.JoinHorizontal(lipgloss.Top, leftCol, rightCol)
}

// growRow gives slot i of a column want rows, taking them one at a time from
// the tallest of the others, none of which goes under least.
func growRow(hs []int, i, want, least int) {
	for hs[i] < want {
		from := -1
		for j, n := range hs {
			if j != i && n > least && (from < 0 || n > hs[from]) {
				from = j
			}
		}
		if from < 0 {
			return
		}
		hs[from]--
		hs[i]++
	}
}

// splitOverviewWidth divide w em duas colunas com ratio 2 : 1.3.
func splitOverviewWidth(w int) (int, int) {
	left := w * 20 / 33 // ≈ w * 0.606
	if left < 30 {
		left = 30
	}
	if left > w-20 {
		left = w - 20
	}
	if left < 1 {
		left = w / 2
	}
	right := w - left
	return left, right
}

// renderNetBody stacks the throughput trend over the connection list, the way
// the CPU panel stacks its hot functions under the sparkline: the chart says
// how much is moving, the list says who with.
//
// The trend takes two rows and yields them when the panel is too short to hold
// both — the connection list is the part that still says something at three
// rows, since a sparkline squeezed to nothing says nothing at all.
func renderNetBody(m Model, w, h int) string {
	// This panel is one of five in the overview's right column, so it gets
	// three or four body rows at the heights people actually run. The trend
	// therefore degrades rather than waiting for room: two rows of chart when
	// there are four, a single row of figures when there are three, nothing
	// below that. A threshold of five, which is what this had first, meant the
	// trend never appeared here at all.
	trendH := 0
	switch {
	case h >= 4:
		trendH = 2
	case h == 3:
		trendH = 1
	}
	trend := renderNetThroughput(m.NetTxHist, m.NetRxHist, m.netMaxTx, m.netMaxRx, w, trendH)
	if trend == "" {
		return renderNetMini(m.NetConns, w, h, false)
	}
	return trend + "\n" + renderNetMini(m.NetConns, w, h-trendH, false)
}
