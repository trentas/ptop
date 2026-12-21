package bpf

import "testing"

// A skipped run is reported by the event its program hooks (#236), named as
// the gaps and --caps name it.
func TestHookOfNamesTheEvent(t *testing.T) {
	for section, want := range map[string]string{
		"tracepoint/sock/inet_sock_set_state": "sock:inet_sock_set_state",
		"tp_btf/tcp_send_reset":               "tcp:tcp_send_reset",
		"tp_btf/tcp_retransmit_synack":        "tcp:tcp_retransmit_synack",
		"kprobe/tcp_sendmsg":                  "tcp_sendmsg",
	} {
		if got := hookOf(section); got != want {
			t.Errorf("hookOf(%q) = %q, want %q", section, got, want)
		}
	}
}
