//go:build ignore

// gen.go writes the excerpt of the DepSurf dataset (#210) that
// TestAttachPointsAcrossDepSurfKernels reads: for each kernel image, the
// records of every tracepoint and every kernel function ptop's programs hook.
//
//	make depsurf        # fetch at datasetCommit, rewrite the excerpt
//
// DepSurf (Zhong et al., "Revealing the Unstable Foundations of eBPF-Based
// Kernel Extensions", EuroSys '25) describes 25 kernel builds: each
// tracepoint's record and prototype, each function's prototype from BTF, and
// from DWARF whether a function was inlined at any call site, which no host
// keeps. The excerpt is committed, so a test never needs the network; only
// this program touches it.
//
// What is kept, per image, verbatim from the dataset:
//   - tracepoints/<image>.jsonl: the events named by a SEC("tracepoint/…")
//     or SEC("tp_btf/…") in internal/bpf/programs;
//   - types_func and func_groups: the functions named by a SEC("kprobe/…");
//   - types_int: every integer type, for the sizes of the others.
//
// The images are the amd64 builds of 5.8 and later, the kernels ptop runs on.
// The dataset's only arm64 build is 5.4. To move the pin, change
// datasetCommit and run `make depsurf`; a new SEC in a program needs the
// same, and the test says so.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	datasetRepo   = "ShawnZhong/DepSurf-dataset"
	datasetCommit = "e7786080583f40e6b2dc6cadc65012e5d5ad7650" // 2025-04-01
)

var images = []string{
	"5.8.0-25-generic-amd64",
	"5.11.0-16-generic-amd64",
	"5.13.0-19-generic-amd64",
	"5.15.0-25-generic-amd64",
	"5.19.0-21-generic-amd64",
	"6.2.0-20-generic-amd64",
	"6.5.0-9-generic-amd64",
	"6.8.0-31-generic-amd64",
}

// Manifest is what was asked of the dataset: an event or a function missing
// from an image's records is one the kernel lacks only if it was asked for.
type Manifest struct {
	Dataset   string   `json:"dataset"`
	Commit    string   `json:"commit"`
	Images    []string `json:"images"`
	Events    []string `json:"events"`    // group/event, or tp_btf/event
	Functions []string `json:"functions"` // kprobe targets
}

var (
	tracepointSEC = regexp.MustCompile(`SEC\("(?:tracepoint|tp)/([^/"]+)/([^/"]+)"\)`)
	rawTPSEC      = regexp.MustCompile(`SEC\("tp_btf/([^/"]+)"\)`)
	kprobeSEC     = regexp.MustCompile(`SEC\("(?:k(?:ret)?probe|fentry|fexit)/([^/"]+)"\)`)
)

func main() {
	root := flag.String("root", ".", "the repository's root")
	flag.Parse()
	m := Manifest{Dataset: datasetRepo, Commit: datasetCommit, Images: images}
	events, functions, err := hooked(filepath.Join(*root, "internal/bpf/programs"))
	if err != nil {
		fail(err)
	}
	m.Events, m.Functions = events, functions
	byEvent := map[string]bool{}
	for _, e := range events {
		byEvent[e[strings.LastIndex(e, "/")+1:]] = true
	}
	byFunc := map[string]bool{}
	for _, f := range functions {
		byFunc[f] = true
	}
	out := filepath.Join(*root, "internal/bpf/testdata/depsurf")
	client := &http.Client{Timeout: 10 * time.Minute}
	for _, img := range images {
		var buf bytes.Buffer
		fmt.Fprintf(&buf, "{\n\"image\": %q", img)
		sections := []struct{ key, dir, field string }{
			{"tracepoints", "tracepoints", "event_name"},
			{"funcs", "types_func", "name"},
			{"func_groups", "func_groups", "name"},
			{"ints", "types_int", ""},
		}
		for _, sec := range sections {
			var keep map[string]bool
			switch sec.key {
			case "tracepoints":
				keep = byEvent
			case "funcs", "func_groups":
				keep = byFunc
			}
			lines, err := fetch(client, sec.dir+"/"+img+".jsonl", sec.field, keep)
			if err != nil {
				fail(fmt.Errorf("%s %s: %w", img, sec.dir, err))
			}
			fmt.Fprintf(&buf, ",\n%q: [", sec.key)
			for i, l := range lines {
				if i > 0 {
					buf.WriteString(",")
				}
				buf.WriteString("\n")
				buf.Write(l)
			}
			buf.WriteString("\n]")
		}
		buf.WriteString("\n}\n")
		if !json.Valid(buf.Bytes()) {
			fail(fmt.Errorf("%s: the excerpt is not valid JSON", img))
		}
		if err := os.WriteFile(filepath.Join(out, img+".json"), buf.Bytes(), 0o644); err != nil {
			fail(err)
		}
		fmt.Fprintf(os.Stderr, "%s: %d bytes\n", img, buf.Len())
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		fail(err)
	}
	if err := os.WriteFile(filepath.Join(out, "manifest.json"), append(b, '\n'), 0o644); err != nil {
		fail(err)
	}
}

// hooked reads the programs' sources for the events and functions they hook.
func hooked(dir string) (events, functions []string, err error) {
	srcs, err := filepath.Glob(filepath.Join(dir, "*.bpf.c"))
	if err != nil || len(srcs) == 0 {
		return nil, nil, fmt.Errorf("no program sources in %s (%v)", dir, err)
	}
	ev, fn := map[string]bool{}, map[string]bool{}
	for _, src := range srcs {
		b, err := os.ReadFile(src)
		if err != nil {
			return nil, nil, err
		}
		for _, m := range tracepointSEC.FindAllSubmatch(b, -1) {
			ev[string(m[1])+"/"+string(m[2])] = true
		}
		for _, m := range rawTPSEC.FindAllSubmatch(b, -1) {
			ev["tp_btf/"+string(m[1])] = true
		}
		for _, m := range kprobeSEC.FindAllSubmatch(b, -1) {
			fn[string(m[1])] = true
		}
	}
	for e := range ev {
		events = append(events, e)
	}
	for f := range fn {
		functions = append(functions, f)
	}
	sort.Strings(events)
	sort.Strings(functions)
	return events, functions, nil
}

// fetch streams one of the dataset's JSONL files and returns the lines whose
// field names one of keep, compacted. An empty field keeps every line.
func fetch(client *http.Client, path, field string, keep map[string]bool) ([][]byte, error) {
	url := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", datasetRepo, datasetCommit, path)
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	// func_groups is ~90 MB an image: a line that cannot match is not parsed.
	var needles [][]byte
	for name := range keep {
		needles = append(needles, []byte(fmt.Sprintf("%q: %q", field, name)))
	}
	var out [][]byte
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<28)
	for sc.Scan() {
		line := sc.Bytes()
		if field != "" {
			hit := false
			for _, n := range needles {
				if bytes.Contains(line, n) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
			var rec map[string]json.RawMessage
			if err := json.Unmarshal(line, &rec); err != nil {
				return nil, err
			}
			var name string
			if err := json.Unmarshal(rec[field], &name); err != nil || !keep[name] {
				continue
			}
		}
		var c bytes.Buffer
		if err := json.Compact(&c, line); err != nil {
			return nil, err
		}
		out = append(out, c.Bytes())
	}
	if err := sc.Err(); err != nil && err != io.EOF {
		return nil, err
	}
	return out, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "depsurf:", err)
	os.Exit(1)
}
