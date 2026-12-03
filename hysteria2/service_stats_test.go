package hysteria2

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// TestServiceConnectionStats checks that the service reports the connection
// of a client while it is open, with packets in both directions, and drops it
// when the client closes.
func TestServiceConnectionStats(t *testing.T) {
	t.Parallel()
	const password = "password"
	server := startTestService(t, newTestTLSConfig(t), "127.0.0.1:0", password)
	if stats := server.service.ConnectionStats(); len(stats) != 0 {
		t.Fatalf("%d connections before the first client", len(stats))
	}
	client, err := NewClient(ClientOptions{
		Context:       context.Background(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: M.SocksaddrFromNet(server.conn.LocalAddr()),
		Password:      password,
		TLSConfig:     &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn := dialTestEcho(t, client)
	conn.Close()

	stats := server.service.ConnectionStats()
	if len(stats) != 1 {
		t.Fatalf("%d connections with one client, want 1", len(stats))
	}
	if stats[0].PacketsSent == 0 || stats[0].PacketsReceived == 0 {
		t.Fatalf("sent %d and received %d packets, want both above 0", stats[0].PacketsSent, stats[0].PacketsReceived)
	}

	client.CloseWithError(net.ErrClosed)
	deadline := time.Now().Add(5 * time.Second)
	for len(server.service.ConnectionStats()) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the connection is still reported after the client closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
