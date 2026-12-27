package tui

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

func plantedModules() collector.LoadedModules {
	at := func(path string) collector.LoadedModule {
		return collector.LoadedModule{Path: path, BuildID: "0123456789abcdef0123", BuildIDKnown: true, AtAttach: true}
	}
	libc, ssl, late, gone, bare := at("/lib/libc.so.6"), at("/lib/libssl.so.3"), at("/lib/plugin.so"), at("/lib/old.so"), at("/a/app")
	libc.Package = &collector.ModulePackage{Type: collector.PackageDeb, Name: "libc6", Version: "2.36"}
	ssl.Deleted, ssl.BuildIDKnown, ssl.BuildID = true, false, ""
	late.AtAttach, late.MappedBy, late.BuildID = false, sec(5), ""
	gone.UnmappedBy = sec(9)
	return collector.LoadedModules{Timestamp: heldAt, Modules: []collector.LoadedModule{bare, libc, ssl, late, gone},
		Packages: collector.PackageSources{DBs: []collector.PackageDB{{Type: collector.PackageDeb, Read: true}, {Type: collector.PackageRPM, Err: "a sqlite one"}}}}
}

func plantedConfigs(replacements int) collector.ConfigReads {
	return collector.ConfigReads{Timestamp: heldAt, Volumes: []collector.ConfigVolume{
		{Name: "app", Kind: collector.ConfigKindConfigMap, MountPoint: "/etc/app", ObservedFrom: heldAt, Replacements: replacements, ReplacedBy: sec(60), TotalFiles: 5, OmittedOpens: 6,
			Files: []collector.ConfigFile{
				{Name: "new.conf", Opens: 3, LastOpen: sec(61), Fact: collector.ConfigRereadAfterReplacement},
				{Name: "old.conf", Opens: 1, LastOpen: sec(1), Fact: collector.ConfigNotReread, Removed: true},
				{Name: "idle.conf", Fact: collector.ConfigNotOpenedSince}}},
		{Name: "tls", Kind: collector.ConfigKindSecret, MountPoint: "/etc/tls/key", SubPath: true, ObservedFrom: heldAt, TotalFiles: 1,
			Files: []collector.ConfigFile{{Name: "key", Opens: 1, LastOpen: sec(2)}}},
		{Name: "quiet", Kind: collector.ConfigKindProjected, MountPoint: "/var/run/q", ObservedFrom: heldAt},
	}}
}

func filesModel() Model {
	m := Model{Width: 140, Height: 40, ActiveTab: TabFD, showFiles: true, modulesSource: "/proc"}
	return one(one(m, plantedModules()), plantedConfigs(1))
}

func linesAre(t *testing.T, out string, want ...string) {
	t.Helper()
	got := strings.Split(ansiRe.ReplaceAllString(out, ""), "\n")
	if len(got) != len(want) {
		t.Errorf("%d lines, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
		return
	}
	for i := range want {
		if squash(got[i]) != want[i] {
			t.Errorf("line %d = %q, want %q", i, squash(got[i]), want[i])
		}
	}
}

func TestModules(t *testing.T) {
	linesAre(t, renderModules(plantedModules(), "", 120, 10),
		"4 loaded · 1 no longer the file on disk · rpm packages not read: a sqlite one",
		"PATH PACKAGE BUILD-ID",
		"replaced or removed /lib/libssl.so.3 – not readable",
		"loaded by 09:00:05 /lib/plugin.so – none",
		"/a/app – 0123456789ab",
		"/lib/libc.so.6 libc6 2.36 0123456789ab",
		"unloaded 09:00:09 /lib/old.so – 0123456789ab")
	linesAre(t, renderModules(plantedModules(), "LIBC6", 120, 10),
		"4 loaded · 1 no longer the file on disk · rpm packages not read: a sqlite one", "PATH PACKAGE BUILD-ID", "/lib/libc.so.6 libc6 2.36 0123456789ab")
	if got := packagesNote(collector.PackageSources{Err: "permission denied"}); got != "packages not read: permission denied" {
		t.Errorf("= %q", got)
	}
	if got := packagesNote(collector.PackageSources{}); got != "no package database ptop reads in the target's root" {
		t.Errorf("= %q", got)
	}
}

func TestConfigFiles(t *testing.T) {
	linesAre(t, strings.Join(configLines(plantedConfigs(1), 140), "\n"),
		"app configmap at /etc/app · replaced 1×, last by 09:01:00",
		"new.conf opened since the last replacement · 3 opens, last 09:01:01",
		"old.conf NOT opened since the last replacement · 1 open, last 09:00:01 · no longer in the volume",
		"idle.conf not opened since 09:00:00",
		"… 2 more files, 6 opens",
		"tls secret at /etc/tls/key · sub-path mount: never follows an update",
		"key opened around the replacement: before or after is not known · 1 open, last 09:00:02",
		"quiet projected at /var/run/q · no replacement since 09:00:00, unknown before")
	view := func(m Model) string { return ansiRe.ReplaceAllString(renderFilesView(m, 140, 36), "") }
	if got := view(filesModel()); !strings.Contains(got, "MOUNTED CONFIG FILES") {
		t.Errorf("no config files:\n%s", got)
	}
	if got := view(one(filesModel(), collector.ConfigReads{Timestamp: heldAt})); strings.Contains(got, "MOUNTED CONFIG FILES") {
		t.Error("a panel for a target with no such mount")
	}
}

func TestFilesTimeline(t *testing.T) {
	m := filesModel()
	if len(m.Timeline) != 0 {
		t.Fatalf("the first inventory is news: %+v", m.Timeline)
	}
	v := plantedModules()
	v.Modules[2].BuildID, v.Modules[2].BuildIDKnown = "77", true // read late: the same file
	m = one(m, v)
	if len(m.Timeline) != 0 {
		t.Fatalf("nothing was loaded: %+v", m.Timeline)
	}
	v = plantedModules()
	v.Modules[3].UnmappedBy = sec(20)
	for _, p := range []string{"/lib/z.so", "/lib/b.so", "/lib/libssl.so.3"} { // the last one beside the file it replaced
		v.Modules = append(v.Modules, collector.LoadedModule{Path: p, MappedBy: sec(20)})
	}
	m = one(one(m, v), plantedConfigs(2))
	var got []string
	for _, e := range m.Timeline {
		got = append(got, e.Category+" "+e.Message)
	}
	want := []string{"io configmap app replaced at /etc/app", "proc module loaded /lib/b.so and 2 more", "proc module unloaded /lib/plugin.so"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("timeline:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestFilesNoSource(t *testing.T) {
	m := one(filesModel(), collector.ProbeChange{Timestamp: heldAt, Status: collector.ProbeStatus{Name: collector.SubsystemModules, State: collector.ProbeFailed, Detail: "permission denied"}})
	out := ansiRe.ReplaceAllString(renderFilesView(m, 140, 36), "")
	if !strings.Contains(out, "permission denied") || strings.Contains(out, "libssl") || !strings.Contains(out, "new.conf") {
		t.Errorf("modules failed:\n%s", out)
	}
	m = one(m, collector.ProbeChange{Timestamp: heldAt, Status: collector.ProbeStatus{Name: collector.SubsystemIO, State: collector.ProbeFailed, Detail: "x"}})
	if strings.Contains(renderFilesView(m, 140, 36), "new.conf") {
		t.Error("the opens of a probe that failed are still shown")
	}
	if out := renderFilesView(Model{modulesSource: "/proc"}, 100, 20); !strings.Contains(out, "(measuring…)") {
		t.Error("before a reading")
	}
}

func TestFilesViewFits(t *testing.T) {
	m := filesModel()
	for j := 0; j < 80; j++ {
		m.Modules.Modules = append(m.Modules.Modules, collector.LoadedModule{Path: fmt.Sprintf("/%s/%d.so", strings.Repeat("d", 200), j), AtAttach: true,
			Package: &collector.ModulePackage{Name: strings.Repeat("p", 80), Version: "1"}})
		m.Configs.Volumes[0].Files = append(m.Configs.Volumes[0].Files, collector.ConfigFile{Name: strings.Repeat("k", 200), Opens: 1})
	}
	m.Modules.Omitted = 12
	for w := minTerminalWidth; w < 220; w += 3 {
		for h := minContentHeight; h < 60; h += 4 {
			out := renderFilesView(m, w, h)
			if lipgloss.Width(out) > w || lipgloss.Height(out) != h {
				t.Fatalf("%dx%d: drawn %dx%d", w, h, lipgloss.Width(out), lipgloss.Height(out))
			}
			if !strings.Contains(out, "more module") || !strings.Contains(out, "more line") {
				t.Fatalf("%dx%d does not say what it cut:\n%s", w, h, ansiRe.ReplaceAllString(out, ""))
			}
		}
	}
	// A long path keeps its end, which is what names the file.
	if out := ansiRe.ReplaceAllString(renderModules(*m.Modules, "", 78, 12), ""); !strings.Contains(out, "/0.so") {
		t.Errorf("no file name in\n%s", out)
	}
}

func TestFilesKeysAndExport(t *testing.T) {
	m := NewModel(Config{FPS: 5})
	m.Width, m.Height, m.ActiveTab = 140, 40, TabFD
	press := func(m Model, k string) Model {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)})
		return next.(Model)
	}
	if out := ansiRe.ReplaceAllString(m.View(), ""); !strings.Contains(out, "C FILES") {
		t.Error("the key is not said on F6")
	}
	m = press(m, "c")
	m.render.commit = true
	if out := ansiRe.ReplaceAllString(m.View(), ""); !strings.Contains(out, "LOADED MODULES · C FILE DESCRIPTORS") || !strings.Contains(out, "limits.yaml") {
		t.Errorf("no files after c:\n%s", out)
	}
	// "/" cycles the fd types only over the fds.
	if got := press(m, "/"); got.inputMode != InputModeFilter || got.FDFilter != m.FDFilter {
		t.Errorf("/ over the files: mode %v, fd type %q", got.inputMode, got.FDFilter)
	}
	b, err := json.Marshal(buildSnapshot(m).Data)
	if err != nil || !strings.Contains(string(b), `"modules":{`) || !strings.Contains(string(b), `"config_reads":{`) {
		t.Errorf("not in the export: %v", err)
	}
}
