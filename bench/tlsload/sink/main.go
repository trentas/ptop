// Command sink is the TLS server bench/tlsload/run.sh writes to: it accepts
// on the address given, with the certificate and key given, and discards
// what it reads.
//
//	sink <host:port> <cert.pem> <key.pem>
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"os"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: sink <host:port> <cert.pem> <key.pem>")
		os.Exit(2)
	}
	cert, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ln, err := tls.Listen("tcp4", os.Args[1], &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() { _, _ = io.Copy(io.Discard, c); _ = c.Close() }()
	}
}
