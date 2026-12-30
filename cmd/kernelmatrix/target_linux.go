//go:build linux && ebpf

package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The Go target: every behaviour a collector is asked to see, over and over
// until stdin closes. One is enough for an event, and repeating them means no
// collector has to be attached at a given instant.

// matrixBurn is the function the CPU profile has to name.
//
//go:noinline
func matrixBurn(until time.Time) (n uint64) {
	for time.Now().Before(until) {
		for i := range uint64(2000) {
			n = n*31 + i
		}
	}
	return n
}

var (
	sink      any
	futexWord uint32
	hangWord  uint32
)

const (
	dataFile         = "/ptop-matrix.data" // below os.TempDir()
	resolverIP       = "127.0.0.97"
	matrixSNI        = "matrix.test"
	matrixClosed     = 9   // the discard port, which nobody has open
	futexWaitPrivate = 128 // FUTEX_WAIT | FUTEX_PRIVATE_FLAG
)

func runTarget(peer string) {
	// Blocked for good: what waits reports.
	go func() {
		runtime.LockOSThread()
		for {
			_, _, _ = unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&hangWord)), futexWaitPrivate, 0, 0, 0, 0)
		}
	}()
	// Contended futex waits, and sleeps for offcpu.
	go func() {
		runtime.LockOSThread()
		ts := unix.NsecToTimespec(int64(5 * time.Millisecond))
		for {
			_, _, _ = unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&futexWord)), futexWaitPrivate, 0, uintptr(unsafe.Pointer(&ts)), 0, 0)
			_ = unix.Nanosleep(&ts, nil)
		}
	}()
	go func() {
		runtime.LockOSThread()
		for {
			sink = matrixBurn(time.Now().Add(20 * time.Millisecond))
			time.Sleep(20 * time.Millisecond)
		}
	}()
	// A connection long enough for a reading to hold it.
	go func() {
		for {
			if c, err := net.Dial("tcp4", peer); err == nil {
				_, _ = c.Write(make([]byte, 1000))
				_, _ = io.ReadFull(c, make([]byte, 1000))
				time.Sleep(3 * time.Second)
				_ = c.Close()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	go func() {
		for i := 0; ; i++ {
			for range 50 {
				unix.Getppid()
			}
			if f, err := os.Create(os.TempDir() + dataFile); err == nil {
				_, _ = f.Write(make([]byte, 4096))
				_ = f.Close()
			}
			for _, prot := range []int{unix.PROT_READ | unix.PROT_WRITE, unix.PROT_READ | unix.PROT_EXEC} {
				if b, err := unix.Mmap(-1, 0, 4096, prot, unix.MAP_PRIVATE|unix.MAP_ANON); err == nil {
					_ = unix.Munmap(b)
				}
			}
			for range 32 {
				sink = make([]byte, 256<<10)
			}
			runtime.GC()
			_ = unix.Kill(os.Getpid(), unix.SIGURG)
			if i%10 == 0 {
				_ = exec.Command("/proc/self/exe", "-noop").Run()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	// A question on one socket, and its answer read.
	go func() {
		q := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06matrix\x04test\x00\x00\x01\x00\x01")
		for {
			if c, err := net.Dial("udp4", resolverIP+":53"); err == nil {
				_ = c.SetDeadline(time.Now().Add(time.Second))
				_, _ = c.Write(q)
				_, _ = c.Read(make([]byte, 512))
				_ = c.Close()
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	// Datagrams that the kernel throws away (#232).
	go func() {
		for {
			if c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: matrixClosed}); err == nil {
				_, _ = c.Write([]byte("drop"))
				_ = c.Close()
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	go matrixDB()
	// A name dialled.
	go func() {
		_, port, _ := net.SplitHostPort(peer)
		for {
			if c, err := net.Dial("tcp4", "localhost:"+port); err == nil {
				_ = c.Close()
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
	go matrixTLS()
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// matrixDB asks a server of its own process what a PostgreSQL client asks first, whether
// it has TLS, and is told no (#230).
func matrixDB() {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return
	}
	ask := []byte{0, 0, 0, 8, 4, 210, 22, 47}
	go func() {
		for {
			if c, err := ln.Accept(); err == nil {
				if _, err := io.ReadFull(c, make([]byte, len(ask))); err == nil {
					_, _ = c.Write([]byte("N"))
				}
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}
		}
	}()
	for {
		if c, err := net.Dial("tcp4", ln.Addr().String()); err == nil {
			_, _ = c.Write(ask)
			_, _ = c.Read(make([]byte, 1))
			_ = c.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// matrixTLS makes TLS handshakes with a server of its own process: a key and a
// certificate once, and the cheapest exchange, since a kernel may be emulated.
func matrixTLS() {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, key)
	if err != nil {
		return
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		return
	}
	go func() {
		for {
			if c, err := ln.Accept(); err == nil {
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}
		}
	}()
	for {
		c, err := tls.Dial("tcp4", ln.Addr().String(), &tls.Config{ServerName: matrixSNI, InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}})
		if err == nil {
			_ = c.Close()
		}
		time.Sleep(200 * time.Millisecond)
	}
}
