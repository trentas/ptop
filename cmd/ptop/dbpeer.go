package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/trentas/ptop/pkg/collector"
)

// dbPeerFlag is --db-peer, once for each server (#230).
type dbPeerFlag []collector.DBPeer

func (f *dbPeerFlag) String() string { return "" }

func (f *dbPeerFlag) Set(spec string) error {
	peers, err := collector.ParseDBPeer(spec, func(host string) ([]netip.Addr, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err == nil {
			// Read once: what the name has later is not followed.
			fmt.Fprintf(os.Stderr, "[ptop] --db-peer %s: %s is %v\n", spec, host, addrs)
		}
		return addrs, err
	})
	*f = append(*f, peers...)
	return err
}
