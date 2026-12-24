package main

import (
	"testing"
	"time"

	"github.com/trentas/ptop/internal/node"
)

func TestCheckNodeFlags(t *testing.T) {
	for _, c := range []struct {
		name  string
		node  bool
		serve string
		bytes int
		age   time.Duration
		given []string
		ok    bool
	}{
		{"no node mode", false, "", 0, 0, []string{"pid"}, true},
		{"its flag without it", false, "", 0, 0, []string{"node-ring-age"}, false},
		{"served", true, "unix:///x", node.DefaultRingBytes, time.Minute, []string{"node", "serve", "events"}, true},
		{"not served", true, "", node.DefaultRingBytes, time.Minute, []string{"node"}, false},
		{"with a target", true, "unix:///x", node.DefaultRingBytes, time.Minute, []string{"node", "serve", "pid"}, false},
		{"with an export", true, "unix:///x", node.DefaultRingBytes, time.Minute, []string{"node", "serve", "export"}, false},
		{"a ring that holds nothing", true, "unix:///x", 1, time.Minute, []string{"node", "serve"}, false},
		{"a ring of no age", true, "unix:///x", node.DefaultRingBytes, 0, []string{"node", "serve"}, false},
	} {
		given := map[string]bool{}
		for _, f := range c.given {
			given[f] = true
		}
		if err := checkNodeFlags(c.node, c.serve, node.ClassSecurityCore, c.bytes, c.age, given); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
