package overlay_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/p2p-overlay-net/overlay/pkg/native"
	"github.com/p2p-overlay-net/overlay/pkg/overlay"
)

func waitConn(t *testing.T, ch <-chan *native.Conn, errCh <-chan error, timeout time.Duration) *native.Conn {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case err := <-errCh:
		t.Fatalf("Accept failed: %v", err)
		return nil
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for incoming Native connection")
		return nil
	}
}

// TestNativeUDPEndToEndKCPEcho verifies two Native Peers over Raw UDP:
// Connect -> KCP multi-segment E2EE transfer -> Accept -> bidirectional Read/Write.
// It also catches the old KCP output-callback reentrant SetBackpressure deadlock.
func TestNativeUDPEndToEndKCPEcho(t *testing.T) {
	cfgA := native.Config{UDPListenAddr: "127.0.0.1:0", NetworkSecret: "native-test-secret", WorkerShards: 2, IsSuperNode: true}
	cfgB := native.Config{UDPListenAddr: "127.0.0.1:0", NetworkSecret: "native-test-secret", WorkerShards: 2}
	nodeA, err := native.Listen(cfgA)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()
	nodeB, err := native.Listen(cfgB)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()

	if nodeA.UDPAddr() == nil || nodeB.UDPAddr() == nil {
		t.Fatal("expected UDP listeners to be bound")
	}
	if err := nodeA.AddDirectUDPLink(nodeB.NodeID(), nodeB.UDPAddr().String()); err != nil {
		t.Fatal(err)
	}
	if err := nodeB.AddDirectUDPLink(nodeA.NodeID(), nodeA.UDPAddr().String()); err != nil {
		t.Fatal(err)
	}

	acceptCh := make(chan *native.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := nodeB.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		acceptCh <- conn
	}()

	connA, err := nodeA.Connect(nodeB.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	_ = connA.SetDeadline(time.Now().Add(15 * time.Second))

	// > 32 KCP fragments (~40 KB) to exercise multi-segment reassembly and the ticker path.
	payloadA := bytes.Repeat([]byte("NATIVE-UDP-KCP-E2EE-"), 1900)
	if n, err := connA.Write(payloadA); err != nil || n != len(payloadA) {
		t.Fatalf("connA.Write: n=%d err=%v", n, err)
	}
	connB := waitConn(t, acceptCh, acceptErr, 10*time.Second)
	defer connB.Close()
	_ = connB.SetDeadline(time.Now().Add(15 * time.Second))

	gotA := make([]byte, len(payloadA))
	if _, err := io.ReadFull(connB, gotA); err != nil {
		t.Fatalf("connB.Read: %v", err)
	}
	if !bytes.Equal(gotA, payloadA) {
		t.Fatalf("payload A->B corrupted (%d bytes)", len(gotA))
	}
	if connB.RemoteNodeID() != nodeA.NodeID() || connA.RemoteNodeID() != nodeB.NodeID() {
		t.Fatalf("unexpected remote NodeIDs")
	}

	// Bidirectional: B echoes back a different payload.
	payloadB := bytes.Repeat([]byte("echo-BACK-"), 700)
	if _, err := connB.Write(payloadB); err != nil {
		t.Fatalf("connB.Write: %v", err)
	}
	gotB := make([]byte, len(payloadB))
	if _, err := io.ReadFull(connA, gotB); err != nil {
		t.Fatalf("connA.Read: %v", err)
	}
	if !bytes.Equal(gotB, payloadB) {
		t.Fatalf("payload B->A corrupted")
	}

	// Read deadline must be honored when no payload is pending.
	_ = connA.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	buf := make([]byte, 16)
	if _, err := connA.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
	}
}

// TestNativeWriteFailsFastWithoutRoute verifies Connect is 0-RTT (returns immediately)
// while Write reports an error when no direct link or relay is available.
func TestNativeWriteFailsFastWithoutRoute(t *testing.T) {
	node, err := native.Listen(native.Config{UDPListenAddr: "127.0.0.1:0", NetworkSecret: "native-test-secret", WorkerShards: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	unknown := overlay.NodeID(0x1234567890abcdef)
	conn, err := node.Connect(unknown)
	if err != nil {
		t.Fatalf("Connect should succeed in 0-RTT mode: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err == nil {
		t.Fatalf("expected Write to fail when no route exists")
	}
}