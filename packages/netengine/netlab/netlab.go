//go:build linux

// Package netlab builds disposable network-namespace topologies for testing
// HomeLink's data plane with real WireGuard and nftables. It is designed to
// run inside an unprivileged user namespace ("unshare -rn"), so the host's
// interfaces, routes and firewall are never touched.
package netlab

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netns"
)

// NS is one network namespace.
type NS struct {
	Name string
	h    netns.NsHandle
}

// New creates an empty namespace with loopback up.
func New(t testing.TB, name string) *NS {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("get current netns: %v", err)
	}
	defer orig.Close()
	h, err := netns.New()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("create netns %s: %v", name, err)
	}
	if err := netns.Set(orig); err != nil {
		// Leave the thread locked so the runtime discards it.
		t.Fatalf("restore netns: %v", err)
	}
	runtime.UnlockOSThread()

	ns := &NS{Name: name, h: h}
	t.Cleanup(func() { h.Close() })
	ns.Run(t, "ip", "link", "set", "lo", "up")
	return ns
}

// Do runs fn with the calling OS thread switched into the namespace. Sockets
// created and processes started inside fn belong to the namespace.
func (n *NS) Do(fn func() error) error {
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer orig.Close()
	if err := netns.Set(n.h); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("enter %s: %w", n.Name, err)
	}
	fnErr := fn()
	if err := netns.Set(orig); err != nil {
		return fmt.Errorf("restore netns after %s: %w", n.Name, err) // thread stays locked and is discarded
	}
	runtime.UnlockOSThread()
	return fnErr
}

// Run executes a command in the namespace and fails the test on error.
func (n *NS) Run(t testing.TB, name string, args ...string) string {
	t.Helper()
	out, err := n.Exec(nil, name, args...)
	if err != nil {
		t.Fatalf("[%s] %v", n.Name, err)
	}
	return out
}

// Exec executes a command in the namespace with optional stdin.
func (n *NS) Exec(stdin []byte, name string, args ...string) (string, error) {
	var out []byte
	err := n.Do(func() error {
		cmd := exec.Command(name, args...)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		var err error
		out, err = cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
		}
		return nil
	})
	return string(out), err
}

// Veth connects a and b with a veth pair named aIf (in a) and bIf (in b).
func Veth(t testing.TB, a *NS, aIf string, b *NS, bIf string) {
	t.Helper()
	target := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), int(b.h))
	a.Run(t, "ip", "link", "add", aIf, "type", "veth", "peer", "name", bIf, "netns", target)
	a.Run(t, "ip", "link", "set", aIf, "up")
	b.Run(t, "ip", "link", "set", bIf, "up")
}

// Sysctl sets a sysctl inside the namespace.
func (n *NS) Sysctl(t testing.TB, key, value string) {
	t.Helper()
	n.Run(t, "sysctl", "-q", "-w", key+"="+value)
}

// Echo starts a TCP server in the namespace that replies with the client's
// source address and closes. It stops when the test ends.
func (n *NS) Echo(t testing.TB, addr string) {
	t.Helper()
	var ln net.Listener
	if err := n.Do(func() error {
		var err error
		ln, err = net.Listen("tcp", addr)
		return err
	}); err != nil {
		t.Fatalf("[%s] listen %s: %v", n.Name, addr, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			_, _ = io.WriteString(c, host)
			c.Close()
		}
	}()
}

// Dial connects from the namespace to an Echo server and returns the source
// address the server observed.
func (n *NS) Dial(addr string, timeout time.Duration) (string, error) {
	var conn net.Conn
	if err := n.Do(func() error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		var err error
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		return err
	}); err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	b, err := io.ReadAll(conn)
	return string(b), err
}

func isRoot() bool { return os.Geteuid() == 0 }
