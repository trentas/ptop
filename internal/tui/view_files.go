package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// renderFilesView is F6's other half (#333), on the key c: the files the target
// has mapped executable, and the mounted config files it read. The second is
// there only for a target with such mounts.
func renderFilesView(m Model, w, h int) string {
	if w < minTerminalWidth || h < minContentHeight {
		return MutedStyle.Render("(terminal too small)")
	}
	configH := 0
	if m.Configs != nil && len(m.Configs.Volumes) > 0 {
		// As tall as its rows, up to half: a target has few volumes.
		configH = min(len(configLines(*m.Configs, w-2))+3, h/2)
	}
	title := "Loaded modules · c file descriptors"
	if m.filter != "" {
		title = fmt.Sprintf("Loaded modules with %q · c file descriptors", m.filter)
	}
	var body string
	modW, modH := w-2, h-configH-3
	switch why, none := m.notRunning(collector.SubsystemModules, m.modulesSource, "read from /proc/<pid>/maps, Linux only"); {
	case none:
		body = renderNoSource(why, modW, modH)
	case m.Modules == nil:
		body = MutedStyle.Render("(measuring…)")
	default:
		body = renderModules(*m.Modules, m.filter, modW, modH)
	}
	out := Panel(title, body, w, h-configH)
	if configH > 0 {
		lines := configLines(*m.Configs, w-2)
		body := strings.Join(cutRows(len(lines), len(lines), configH-3, w-2, "line", func(i int) string { return lines[i] }), "\n")
		out = lipgloss.JoinVertical(lipgloss.Left, out, Panel("Mounted config files", body, w, configH))
	}
	return out
}

// moduleRank orders the rows: a file that is no longer the one on disk, then
// what was loaded after the attach, then the rest, and what was unloaded last.
func moduleRank(x collector.LoadedModule) int {
	switch {
	case !x.UnmappedBy.IsZero():
		return 3
	case x.Deleted:
		return 0
	case !x.AtAttach:
		return 1
	}
	return 2
}

func moduleState(x collector.LoadedModule) (string, lipgloss.Color) {
	switch moduleRank(x) {
	case 0:
		return "replaced or removed", ColorAmber
	case 1:
		return "loaded by " + x.MappedBy.Format("15:04:05"), ColorCyan
	case 3:
		return "unloaded " + x.UnmappedBy.Format("15:04:05"), ColorDim
	}
	return "", ColorMuted
}

// moduleBuildID tells a file with no build-id from one whose could not be read.
func moduleBuildID(x collector.LoadedModule) string {
	switch {
	case !x.BuildIDKnown:
		return "not readable"
	case x.BuildID == "":
		return "none"
	}
	return x.BuildID[:min(len(x.BuildID), 12)]
}

func modulePackage(x collector.LoadedModule) string {
	if x.Package == nil {
		return "–"
	}
	return strings.TrimSpace(x.Package.Name + " " + x.Package.Version)
}

// packagesNote is why a module may have no package.
func packagesNote(p collector.PackageSources) string {
	if p.Err != "" {
		return "packages not read: " + p.Err
	}
	if len(p.DBs) == 0 {
		return "no package database ptop reads in the target's root"
	}
	var parts []string
	for _, db := range p.DBs {
		if !db.Read {
			parts = append(parts, fmt.Sprintf("%s packages not read: %s", db.Type, db.Err))
		}
	}
	return strings.Join(parts, " · ")
}

func renderModules(v collector.LoadedModules, filter string, w, h int) string {
	mods := make([]collector.LoadedModule, 0, len(v.Modules))
	live, replaced := 0, 0
	for _, x := range v.Modules {
		if x.UnmappedBy.IsZero() {
			live++
			if x.Deleted {
				replaced++
			}
		}
		if f := strings.ToLower(filter); f == "" || strings.Contains(strings.ToLower(x.Path+" "+modulePackage(x)), f) {
			mods = append(mods, x)
		}
	}
	sort.SliceStable(mods, func(i, j int) bool {
		if a, b := moduleRank(mods[i]), moduleRank(mods[j]); a != b {
			return a < b
		}
		return mods[i].Path < mods[j].Path
	})
	l := heldLine{BrightStyle.Render(fmt.Sprint(live)) + MutedStyle.Render(" loaded")}
	if replaced > 0 {
		l = append(l, AmberStyle.Render(fmt.Sprintf("%d no longer the file on disk", replaced)))
	}
	if v.Omitted > 0 {
		l = append(l, AmberStyle.Render(fmt.Sprintf("%d more not listed: no room", v.Omitted)))
	}
	if note := packagesNote(v.Packages); note != "" {
		l = append(l, DimStyle.Render(note))
	}
	lines := []string{l.render(w)}
	if len(mods) == 0 {
		return strings.Join(append(lines, MutedStyle.Render("(none)"))[:min(2, max(h, 1))], "\n")
	}

	const stateW, idW = 19, 12
	pkgW := min(34, w/4)
	pathW := w - stateW - idW - pkgW - 3
	showID := pathW >= 20
	if !showID {
		pathW += idW + 1
	}
	cells := func(state, path, pkg, id string) string {
		s := padRight(truncate(state, stateW), stateW) + " " + padRight(truncateLeft(path, pathW), pathW) + " " + padRight(truncate(pkg, pkgW), pkgW)
		if showID {
			s += " " + padRight(truncate(id, idW), idW)
		}
		return truncate(s, w)
	}
	if h-len(lines) >= 2 {
		lines = append(lines, MutedStyle.Render(cells("", "PATH", "PACKAGE", "BUILD-ID")))
	}
	return strings.Join(append(lines, cutRows(len(mods), len(mods), h-len(lines), w, "module", func(i int) string {
		x := mods[i]
		state, color := moduleState(x)
		return lipgloss.NewStyle().Foreground(color).Background(ColorPanel).Render(cells(state, x.Path, modulePackage(x), moduleBuildID(x)))
	})...), "\n")
}

// configFactText is what a file's opens say against its volume's replacements.
// An open is an open: whether the program applied what it read is not known.
func configFactText(f collector.ConfigFact, v collector.ConfigVolume) (string, lipgloss.Color) {
	switch f {
	case collector.ConfigRereadAfterReplacement:
		return "opened since the last replacement", ColorGreen
	case collector.ConfigNotReread:
		return "NOT opened since the last replacement", ColorAmber
	case collector.ConfigNeverOpened:
		return "never opened", ColorMuted
	case collector.ConfigNotOpenedSince:
		return "not opened since " + v.ObservedFrom.Format("15:04:05"), ColorMuted
	case collector.ConfigNoReplacementObserved:
		return "opened, no replacement seen", ColorMuted
	}
	return "opened around the replacement: before or after is not known", ColorMuted
}

// configLines is each volume and, under it, its files. Never their contents.
func configLines(c collector.ConfigReads, w int) []string {
	var out []string
	for _, v := range c.Volumes {
		name := v.Name
		if name == "" {
			name = "(volume not named)"
		}
		l := heldLine{BrightStyle.Render(name) + MutedStyle.Render(" "+v.Kind.String()+" at "+v.MountPoint)}
		switch {
		case v.SubPath:
			l = append(l, AmberStyle.Render("sub-path mount: never follows an update"))
		case v.Replacements > 0:
			l = append(l, CyanStyle.Render(fmt.Sprintf("replaced %d×, last by %s", v.Replacements, v.ReplacedBy.Format("15:04:05"))))
		default:
			l = append(l, MutedStyle.Render("no replacement since "+v.ObservedFrom.Format("15:04:05")+", unknown before"))
		}
		out = append(out, l.render(w))
		for _, f := range v.Files {
			text, color := configFactText(f.Fact, v)
			fl := heldLine{MutedStyle.Render("  "+f.Name+"  ") + lipgloss.NewStyle().Foreground(color).Background(ColorPanel).Render(text)}
			if f.Opens > 0 {
				fl = append(fl, MutedStyle.Render(fmt.Sprintf("%s open%s, last %s", fmtCount(f.Opens), plural(int(f.Opens)), f.LastOpen.Format("15:04:05"))))
			}
			if f.Removed {
				fl = append(fl, AmberStyle.Render("no longer in the volume"))
			}
			out = append(out, fl.render(w))
		}
		if n := v.TotalFiles - len(v.Files); n > 0 {
			out = append(out, DimStyle.Render(truncate(fmt.Sprintf("  … %d more file%s, %s open%s", n, plural(n), fmtCount(v.OmittedOpens), plural(int(v.OmittedOpens))), w)))
		}
	}
	return out
}

// applyModules keeps the inventory and puts on the timeline what was loaded or
// unloaded since the last one. The first tells no news.
func (m Model) applyModules(v collector.LoadedModules) Model {
	if m.Modules != nil {
		// By how many files of a path there are: a replaced one and its
		// successor share it, and a build-id read late is no other file.
		live := func(l collector.LoadedModules) map[string]int {
			out := map[string]int{}
			for _, x := range l.Modules {
				if x.UnmappedBy.IsZero() {
					out[x.Path]++
				}
			}
			return out
		}
		was, is := live(*m.Modules), live(v)
		news := func(what string, now, before map[string]int) {
			var paths []string
			for p, n := range now {
				if n > before[p] {
					paths = append(paths, p)
				}
			}
			if len(paths) == 0 {
				return
			}
			sort.Strings(paths)
			msg := "module " + what + " " + paths[0]
			if n := len(paths) - 1; n > 0 { // one entry for a runtime that loads fifty
				msg += fmt.Sprintf(" and %d more", n)
			}
			m = m.addTimeline(collector.TimelineEvent{Timestamp: v.Timestamp, Category: "proc", Message: msg})
		}
		news("unloaded", was, is)
		news("loaded", is, was)
	}
	m.Modules = &v
	return m
}

// applyConfigs keeps the reading and puts on the timeline a volume the kubelet
// replaced since the last one.
func (m Model) applyConfigs(c collector.ConfigReads) Model {
	if m.Configs != nil {
		was := map[string]int{}
		for _, v := range m.Configs.Volumes {
			was[v.MountPoint] = v.Replacements
		}
		for _, v := range c.Volumes {
			if n, seen := was[v.MountPoint]; seen && v.Replacements > n {
				m = m.addTimeline(collector.TimelineEvent{Timestamp: v.ReplacedBy, Category: "io",
					Message: fmt.Sprintf("%s %s replaced at %s", v.Kind, v.Name, v.MountPoint)})
			}
		}
	}
	m.Configs = &c
	return m
}

// simFiles adds the demo's inventory and a ConfigMap of which one key was not
// opened again.
func (m *Model) simFiles(at time.Time) {
	start := m.StartedAt
	mod := func(path, id, pkg, version string) collector.LoadedModule {
		x := collector.LoadedModule{Path: path, BuildID: id, BuildIDKnown: true, AtAttach: true}
		if pkg != "" {
			x.Package = &collector.ModulePackage{Type: collector.PackageDeb, Name: pkg, Version: version}
		}
		return x
	}
	ssl := mod("/usr/lib/x86_64-linux-gnu/libssl.so.3", "4f1c7a90be2255d1", "", "")
	ssl.Deleted = true
	*m = m.applyModules(collector.LoadedModules{Timestamp: at, Packages: collector.PackageSources{DBs: []collector.PackageDB{{Type: collector.PackageDeb, Read: true}}},
		Modules: []collector.LoadedModule{mod("/app/server", "9d02e1c4ab8f7733", "", ""), mod("/usr/lib/x86_64-linux-gnu/libc.so.6", "c289da5071a3399d", "libc6", "2.36-9+deb12u9"), ssl}})
	replaced := start.Add(-30 * time.Second)
	*m = m.applyConfigs(collector.ConfigReads{Timestamp: at, Volumes: []collector.ConfigVolume{{Name: "app-config", Kind: collector.ConfigKindConfigMap, MountPoint: "/etc/app",
		ObservedFrom: start.Add(-time.Minute), Replacements: 1, ReplacedBy: replaced, TotalFiles: 2, Files: []collector.ConfigFile{
			{Name: "app.yaml", Opens: 2, LastOpen: replaced.Add(2 * time.Second), Fact: collector.ConfigRereadAfterReplacement},
			{Name: "limits.yaml", Opens: 1, LastOpen: replaced.Add(-20 * time.Second), Fact: collector.ConfigNotReread}}}}})
}
