package main

import (
	"testing"
	"time"

	"github.com/trentas/ptop/internal/node"
)

func TestCheckNodeFlags(t *testing.T) {
	good := nodeFlags{
		on: true, events: node.DefaultClasses, ringBytes: node.DefaultRingBytes, failureRingBytes: node.DefaultFailureRingBytes, ringAge: time.Minute,
		maxCPU: node.DefaultMaxCPUPct, maxMemory: node.DefaultMaxMemoryBytes >> 20, startupWindow: time.Minute,
	}
	with := func(change func(*nodeFlags)) nodeFlags { n := good; change(&n); return n }
	for _, c := range []struct {
		name  string
		n     nodeFlags
		serve string
		given []string
		ok    bool
	}{
		{"no node mode", nodeFlags{}, "", []string{"pid"}, true},
		{"its flag without it", nodeFlags{}, "", []string{"node-ring-age"}, false},
		{"served", good, "unix:///x", []string{"node", "serve", "events", "node-max-cpu"}, true},
		{"not served", good, "", []string{"node"}, false},
		{"a dry run, not served", with(func(n *nodeFlags) { n.dryRun = true }), "", []string{"node", "dry-run"}, true},
		{"with a target", good, "unix:///x", []string{"node", "serve", "pid"}, false},
		{"with an export", good, "unix:///x", []string{"node", "serve", "export"}, false},
		{"a ring that holds nothing", with(func(n *nodeFlags) { n.ringBytes = 1 }), "unix:///x", nil, false},
		{"a failure ring that holds nothing", with(func(n *nodeFlags) { n.failureRingBytes = 1 }), "unix:///x", nil, false},
		{"one class", with(func(n *nodeFlags) { n.events = node.ClassFailure }), "unix:///x", nil, true},
		{"an unknown class", with(func(n *nodeFlags) { n.events = "health" }), "unix:///x", nil, false},
		{"rings past the memory budget together", with(func(n *nodeFlags) { n.failureRingBytes = 80 << 20 }), "unix:///x", nil, false},
		{"the same, with one of them off", with(func(n *nodeFlags) { n.failureRingBytes, n.events = 80<<20, node.ClassSecurityCore }), "unix:///x", nil, true},
		{"a ring of no age", with(func(n *nodeFlags) { n.ringAge = 0 }), "unix:///x", nil, false},
		{"no budget", with(func(n *nodeFlags) { n.maxCPU = 0 }), "unix:///x", nil, false},
		{"a ring past the memory budget", with(func(n *nodeFlags) { n.ringBytes = 128 << 20 }), "unix:///x", nil, false},
		{"no triggers", with(func(n *nodeFlags) { n.maxTriggers = 0 }), "unix:///x", []string{"node-max-triggers"}, true},
		{"fewer than none", with(func(n *nodeFlags) { n.maxTriggers = -1 }), "unix:///x", nil, false},
		{"that ring with room for it", with(func(n *nodeFlags) { n.ringBytes, n.maxMemory = 128<<20, 256 }), "unix:///x", nil, true},
	} {
		given := map[string]bool{}
		for _, f := range c.given {
			given[f] = true
		}
		if err := checkNodeFlags(c.n, c.serve, given); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// 0 is none, where the recorder's own zero is its default.
	if n := with(func(n *nodeFlags) { n.maxTriggers = 0 }).options().MaxTriggers; n >= 0 {
		t.Errorf("--node-max-triggers 0 gives the recorder %d", n)
	}
}
