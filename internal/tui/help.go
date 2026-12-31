package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// sourceProcOrEmpty returns the OS-appropriate non-eBPF source label
// ("/proc" on Linux, "libproc" on macOS) when the collector is running real,
// "" otherwise. Used to annotate the source in the help overlay.
func sourceProcOrEmpty(real bool) string {
	if real {
		return sourceProcEquivalent
	}
	return ""
}

// renderHelpOverlay draws a centered modal with all the keybindings.
// Receives the total content area dimensions; lipgloss.Place centers the card.
//
// The model is passed so we can show collector status at runtime
// (real vs mock) — issue #19 acceptance: "Key or flag to view the status of
// each collector at runtime".
func renderHelpOverlayWithStatus(m Model, w, h int) string {
	// Help overlay lives over the card's ColorPanel. All the styles below
	// set ColorPanel as bg so segments don't leak the terminal's background
	// between words.
	sectionTitle := lipgloss.NewStyle().Foreground(ColorCyan).Background(ColorPanel).Bold(true)
	keyStyle := lipgloss.NewStyle().Foreground(ColorTeal).Background(ColorPanel).Bold(true)
	descStyle := lipgloss.NewStyle().Foreground(ColorText).Background(ColorPanel)
	dimDesc := lipgloss.NewStyle().Foreground(ColorMuted).Background(ColorPanel)

	row := func(key, desc string) string {
		return keyStyle.Render(padRight(key, 14)) + descStyle.Render(" "+desc)
	}
	dimRow := func(key, desc string) string {
		return keyStyle.Render(padRight(key, 14)) + dimDesc.Render(" "+desc)
	}

	statusReal := lipgloss.NewStyle().Foreground(ColorGreen).Background(ColorPanel).Render("● real")
	statusMock := lipgloss.NewStyle().Foreground(ColorAmber).Background(ColorPanel).Render("○ mock")
	statusNA := lipgloss.NewStyle().Foreground(ColorRed).Background(ColorPanel).Render("✕ unavailable")
	sourceStyle := lipgloss.NewStyle().Foreground(ColorMuted).Background(ColorPanel).Italic(true)

	// statusRowNA renders a subsystem with no source, and why: the platform
	// has none (syscalls on macOS Tier 1), a flag switched it off, or its
	// probe failed to attach.
	statusRowNA := func(name, reason string) string {
		row := keyStyle.Render(padRight(name, 14)) + descStyle.Render(" ") + statusNA
		if reason != "" {
			row += sourceStyle.Render(" — " + reason)
		}
		return row
	}

	statusRow := func(name string, isMock bool, source string) string {
		s := statusReal
		if isMock {
			s = statusMock
		}
		row := keyStyle.Render(padRight(name, 14)) + descStyle.Render(" ") + s
		if source != "" {
			row += sourceStyle.Render(" via " + source)
		}
		return row
	}

	// partial marks the source of a probe that attached and cannot see every
	// call it counts (#210): its numbers are real and may be short. The gaps
	// themselves are long prose; the stream's handshake and --caps carry them.
	partialMark := lipgloss.NewStyle().Foreground(ColorAmber).Background(ColorPanel).Render(" · partial")
	partial := func(probe, row string) string {
		if st, ok := m.probes[probe]; ok && st.State == collector.ProbePartial {
			return row + partialMark + sourceStyle.Render(" — see ptop --caps")
		}
		return row
	}

	// statusRowSrc renders a subsystem that is simulated in the demo: "mock"
	// there, "real" with a source, and beside a real target with no source,
	// unavailable with the reason its probe recorded (#149).
	statusRowSrc := func(name string, ps panelSource, source string) string {
		if reason, none := m.noSource(ps); none {
			return statusRowNA(name, reason)
		}
		return statusRow(name, m.demo, source)
	}

	// statusRowMaybeNA picks between the "unavailable" rendering (when
	// the build target has no Tier 1 path for this subsystem) and
	// statusRowSrc.
	statusRowMaybeNA := func(name string, unavailable bool, naReason string, ps panelSource, source string) string {
		if unavailable {
			return statusRowNA(name, naReason)
		}
		return statusRowSrc(name, ps, source)
	}

	// statusRowProbe renders a subsystem that is never simulated: real with
	// its source, else unavailable with the reason its probe recorded (the
	// flag, the attach error), and what it needs only when the probe set has
	// no record of it. A fixed "needs eBPF" beside a probe that failed on a
	// missing capability sent the operator to the wrong fix.
	statusRowProbe := func(name, probe, source, needs string) string {
		if source != "" {
			return partial(probe, statusRow(name, false, source))
		}
		if reason, off := m.probeOff(probe); off {
			return statusRowNA(name, reason)
		}
		return statusRowNA(name, needs)
	}

	lines := []string{
		sectionTitle.Render("Navigation"),
		row("F1-F8", "Switch tab"),
		row("1-8", "Tab shortcut (alternative to F1-F8)"),
		row("Tab", "Next tab"),
		row("Shift+Tab", "Previous tab"),
		"",
		sectionTitle.Render("Filter"),
		row("/", "Open substring filter (or cycle types in F6 when empty)"),
		row("Enter", "Confirm filter"),
		row("Esc", "Cancel input · or clear filter · or close help"),
		row("Ctrl+U", "Clear what's being typed"),
		"",
		sectionTitle.Render("State"),
		row("c", "F3: connections or peers · F6: fds or loaded files · F8: DNS or TLS"),
		row("p, Space", "Pause / resume the display"),
		row("?", "Open / close this screen"),
		row("q, Ctrl+C", "Quit"),
		"",
		sectionTitle.Render("Snapshot / Export"),
		row("s", "One-shot snapshot (ptop-snapshot-<ts>.json)"),
		row("e", "Toggle continuous export (ptop-export-<ts>.jsonl, ~40KB/s)"),
		dimRow("--export", "CLI flag: export from launch + final snapshot on exit"),
		"",
		sectionTitle.Render("Collectors"),
		statusRowMaybeNA("syscalls", syscallsUnavailable, "no public per-syscall trace on macOS (see #22)",
			srcSyscalls, m.syscallsSource),
		statusRowSrc("cpu", srcCPU, m.cpuSource),
		// CPU attribution (#125) is eBPF-only and never simulated: "real via
		// eBPF" when the sampler attached, else unavailable with why (macOS,
		// --no-ebpf, or the attach error) — never "mock".
		statusRowProbe("cpu-sites", collector.SubsystemCPUProf, m.cpuProfSource,
			"needs eBPF (perf_event stack sampler)"),
		statusRowMaybeNA("io-files", ioFilesUnavailable, "no public per-file VFS hook on macOS (see #22)",
			srcIOFiles, m.ioFilesSource),
		partial(collector.SubsystemNetwork, statusRowSrc("network", srcNetwork, m.netSource)),
		statusRowSrc("memory", srcMemory, m.memSource),
		// Heap is eBPF-only and never simulated: "real via eBPF" when the libc
		// or Go allocator uprobes attached, else unavailable with why (macOS,
		// --no-ebpf, the attach error, or a target with neither allocator).
		statusRowProbe("heap", collector.SubsystemHeap, m.heapSource,
			"needs eBPF + a libc-linked or Go target") + sourceStyle.Render(m.probeCostNote(collector.SubsystemHeap)),
		statusRowMaybeNA("locks", locksUnavailable, "no public __ulock_wait hook on macOS (see #22)",
			srcLocks, m.locksSource),
		// Signals (#58) are eBPF-only and never simulated.
		statusRowProbe("signals", collector.SubsystemSignals, m.signalsSource,
			"needs eBPF (signal_generate tracepoint)"),
		// TLS payload (#55) is opt-in (--tls) and stream/export-only. "off" when
		// not requested; "real via eBPF (libssl)" when attached; "unavailable"
		// when requested but no libssl is mapped (Go/static target).
		func() string {
			if m.tlsSource != "" && m.cfg.TLSClassify {
				return statusRow("tls", false, m.tlsSource+" (libssl, counts only)")
			}
			if m.tlsSource != "" {
				return statusRow("tls", false, m.tlsSource+" (libssl)")
			}
			if m.cfg.TLS || m.cfg.TLSClassify {
				return statusRowProbe("tls", collector.SubsystemTLS, "",
					"no libssl mapped (Go/static target)")
			}
			return keyStyle.Render(padRight("tls", 14)) + descStyle.Render(" ") +
				lipgloss.NewStyle().Foreground(ColorMuted).Background(ColorPanel).Render("○ off") +
				sourceStyle.Render(" — enable with --tls or --tls-classify")
		}(),
		statusRowSrc("threads", srcThreads, m.threadsSource),
		// Where the asleep time went (#228), F4: eBPF-only.
		statusRowProbe("offcpu", collector.SubsystemOffCPU, m.offCPUSource,
			"needs eBPF (sched_switch classifier, BTF)"),
		// The DNS queries and what became of each (#237), F8: eBPF-only.
		statusRowProbe("dns", collector.SubsystemDNS, m.dnsSource,
			"needs eBPF (raw_syscalls, BTF)"),
		// The CPU used in each enforcement period (#223): in the stream, the report and the
		// snapshot.
		statusRowProbe("cpudemand", collector.SubsystemCPUDemand, m.cpuDemandSource,
			"read from the cgroup's cpu.stat, cgroup v2 only"),
		// The packets the kernel threw away (#232): in the stream, the report and the
		// snapshot. eBPF-only.
		statusRowProbe("drops", collector.SubsystemDrops, m.dropsSource,
			"needs eBPF (skb:kfree_skb with a reason, Linux 5.17)"),
		// How long its databases take to answer (#230): as the packets. eBPF-only.
		statusRowProbe("db", collector.SubsystemDB, m.dbSource, "off by default: --enable db, on a PostgreSQL or MySQL server"),
		statusRowProbe("dbclient", collector.SubsystemDBClient, m.dbClientSource,
			"needs eBPF (a kprobe on tcp_sendmsg, BTF)"),
		// The names asked of the resolver (#217), F8: eBPF-only.
		statusRowProbe("resolver", collector.SubsystemResolver, m.resolverSource,
			"needs eBPF (uprobes on libc and Go's dialer)"),
		// A command's start (#243): the TUI watches a pid, which has none.
		statusRowProbe("startup", collector.SubsystemStartup, "", "ptop -- <command> only"),
		// The TLS handshakes (#215), F8: eBPF-only.
		statusRowProbe("tlsmeta", collector.SubsystemTLSMeta, m.tlsMetaSource,
			"needs eBPF (raw_syscalls, BTF)"),
		statusRowProbe("tlsverify", collector.SubsystemTLSVerify, m.tlsVerifySource,
			"needs eBPF (uprobes on libssl or crypto/tls)"),
		// The threads blocked right now (#244), F4: eBPF-only.
		statusRowProbe("waits", collector.SubsystemWaits, m.waitsSource,
			"needs eBPF (task iterator, BTF)"),
		statusRowSrc("io-wait", srcIOWait, sourceProcOrEmpty(!m.usingMockIOWait)),
		statusRowSrc("io-throughput", srcIOThroughput, sourceProcOrEmpty(!m.usingMockIOThrough)),
		statusRowSrc("fds", srcFDs, sourceProcOrEmpty(!m.usingMockFDs)),
		// Execution context (#60) is /proc-based and never simulated: "real via
		// /proc" when the namespace/cgroup collector started, else structurally
		// unavailable (macOS has no namespaces/cgroups).
		func() string {
			if m.contextSource != "" {
				return statusRow("context", false, m.contextSource)
			}
			return statusRowNA("context", "namespace/cgroup is Linux-only")
		}(),
		// Exec lineage (#60) is eBPF-only and never simulated.
		statusRowProbe("lifecycle", collector.SubsystemLifecycle, m.lifecycleSource,
			"needs eBPF (sched fork/exec/exit)"),
		// Security (#59) is eBPF-only and never simulated; LSM is best-effort
		// on top of the mmap/mprotect tracepoints.
		statusRowProbe("security", collector.SubsystemSecurity, m.securitySource,
			"needs eBPF (PROT_EXEC mmap/mprotect, SELinux AVC)"),
		// What held the target back (#329, #330), F1. A runtime's stops belong
		// to one runtime: any other target's row says it is not one.
		func() string {
			if len(m.HostTrail.vals) == 0 {
				return statusRowNA("host", "limits, pressure and pace are Linux-only")
			}
			row := statusRow("host", m.demo, sourceProcEquivalent)
			if none := m.hostUnread(); none != "" {
				row += sourceStyle.Render(" · not readable: " + none)
			}
			return row
		}(),
		statusRowProbe("gopause", collector.SubsystemGoPause, m.pauseSource(collector.SubsystemGoPause),
			"needs eBPF + a Go target"),
		statusRowProbe("jvmpause", collector.SubsystemJVMPause, m.pauseSource(collector.SubsystemJVMPause),
			"needs eBPF + a JVM target"),
		// The files mapped executable (#290), F6: /proc.
		statusRowProbe("modules", collector.SubsystemModules, m.modulesSource,
			"read from /proc/<pid>/maps, Linux only"),
		// The view is one consumer of the collector bus (#71), never the only
		// one. A non-zero drop count is the honest signal that this view fell
		// behind and is missing values — the same thing a stream subscriber is
		// told about itself.
		func() string {
			detail := "own collectors"
			if !m.ownsFeed {
				detail = "shared with the --serve stream"
			}
			line := keyStyle.Render(padRight("feed", 14)) + descStyle.Render(" ") +
				sourceStyle.Render("one bus consumer — "+detail)
			if m.busSub != nil {
				if d := m.busSub.Dropped(); d > 0 {
					line += lipgloss.NewStyle().Foreground(ColorAmber).Background(ColorPanel).
						Render(fmt.Sprintf(" · dropped %d", d))
				}
			}
			// What the collectors shed before the bus (#272): every consumer
			// misses those, this view included.
			if m.feed != nil {
				if n, probes := shedSummary(m.feed.Set.Shed()); n > 0 {
					line += lipgloss.NewStyle().Foreground(ColorAmber).Background(ColorPanel).
						Render(fmt.Sprintf(" · collectors shed %d (%s)", n, probes))
				}
			}
			return line
		}(),
	}
	// What the capture costs (#334): the estimates are on their probes' rows.
	if cost := m.costLines(); cost != nil {
		lines = append(lines, "", sectionTitle.Render("Cost"))
		for _, l := range cost {
			lines = append(lines, dimRow(l[0], l[1]))
		}
	}

	// Scroll: card has border (2 lines) + padding (2 lines) = 4 overhead;
	// if there's still room for scroll indicators (2 lines), maxBody is
	// h - 4 - 2 = h - 6. On 80x24 terminals with chrome taking ~3 lines,
	// contentH ≈ 21, maxBody ≈ 15 — less than the ~30 lines of help. Scroll
	// is actually necessary.
	maxBody := h - 4
	if maxBody < 5 {
		maxBody = 5
	}

	scroll := m.helpScroll
	hasMoreAbove := false
	hasMoreBelow := false

	if len(lines) > maxBody {
		// reserves 2 lines for the scroll indicators
		bodyH := maxBody - 2
		if bodyH < 3 {
			bodyH = 3
		}
		// clamp scroll
		maxScroll := len(lines) - bodyH
		if scroll > maxScroll {
			scroll = maxScroll
		}
		if scroll < 0 {
			scroll = 0
		}
		hasMoreAbove = scroll > 0
		hasMoreBelow = scroll+bodyH < len(lines)
		lines = lines[scroll : scroll+bodyH]
	}

	scrollIndicator := func(visible bool, glyph, hint string) string {
		if !visible {
			return lipgloss.NewStyle().Foreground(ColorPanel).Background(ColorPanel).Render(strings.Repeat(" ", 30))
		}
		return lipgloss.NewStyle().Foreground(ColorTeal).Background(ColorPanel).Italic(true).
			Render(glyph + " " + hint)
	}

	if hasMoreAbove || hasMoreBelow {
		lines = append([]string{scrollIndicator(hasMoreAbove, "↑", "more above (↑/PgUp)")}, lines...)
		lines = append(lines, scrollIndicator(hasMoreBelow, "↓", "more below (↓/PgDn)"))
	}

	body := strings.Join(lines, "\n")

	card := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(ColorCyan).
		Background(ColorPanel).
		Padding(1, 3).
		Render(body)

	// Centers the card over a darkened background. lipgloss.Place paints the
	// total area with the base color and positions the card in the center.
	return lipgloss.Place(w, h,
		lipgloss.Center, lipgloss.Center,
		card,
		lipgloss.WithWhitespaceBackground(ColorBG),
	)
}

// renderFilterInput draws the active input widget instead of the statusbar.
// Shows the cursor as a ▏ block at the end of the buffer. width = m.Width.
func renderFilterInput(m Model, w int) string {
	barBg := lipgloss.Color("#0a0d11")
	prompt := lipgloss.NewStyle().
		Foreground(ColorTeal).
		Background(barBg).
		Bold(true).
		Render(" / ")
	hint := lipgloss.NewStyle().
		Foreground(ColorDim).
		Background(barBg).
		Render(" Enter confirms · Esc cancels · Ctrl+U clears")

	cursor := lipgloss.NewStyle().Foreground(ColorBright).Background(barBg).Render("▏")
	value := lipgloss.NewStyle().Foreground(ColorBright).Background(barBg).Render(m.inputBuf)

	used := lipgloss.Width(prompt) + lipgloss.Width(value) + lipgloss.Width(cursor) + lipgloss.Width(hint)
	gap := w - used - 2
	if gap < 1 {
		gap = 1
	}
	pad := lipgloss.NewStyle().Background(barBg).Render(strings.Repeat(" ", gap))
	edge := lipgloss.NewStyle().Background(barBg).Render(" ")
	return edge + prompt + value + cursor + pad + hint + edge
}

// shedSummary totals what the collectors shed and names the probes that shed.
func shedSummary(counts []collector.ShedCount) (uint64, string) {
	var n uint64
	var probes []string
	for _, c := range counts {
		n += c.Count
		if len(probes) == 0 || probes[len(probes)-1] != c.Probe {
			probes = append(probes, c.Probe)
		}
	}
	return n, strings.Join(probes, ",")
}
