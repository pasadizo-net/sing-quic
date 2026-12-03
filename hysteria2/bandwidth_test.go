package hysteria2

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// TestClientCongestionControl checks which congestion control a client sends
// with, for each bandwidth setting of the client and the server.
func TestClientCongestionControl(t *testing.T) {
	t.Parallel()
	const password = "password"
	tests := []struct {
		name                  string
		sendBPS, receiveBPS   uint64
		ignoreClientBandwidth bool
		brutal                bool
	}{
		{name: "no rates", brutal: false},
		{name: "send rate only", sendBPS: 1_000_000, brutal: true},
		{name: "both rates", sendBPS: 1_000_000, receiveBPS: 1_000_000, brutal: true},
		{name: "receive rate only", receiveBPS: 1_000_000, brutal: false},
		{name: "server ignores the client", sendBPS: 1_000_000, ignoreClientBandwidth: true, brutal: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			service := startTestServiceWithOptions(t, ServiceOptions{
				Context:               context.Background(),
				Logger:                logger.NOP(),
				TLSConfig:             &testTLSConfig{config: newTestTLSConfig(t)},
				Handler:               testEchoHandler{},
				IgnoreClientBandwidth: test.ignoreClientBandwidth,
			}, "127.0.0.1:0", password)
			client, err := NewClient(ClientOptions{
				Context:       context.Background(),
				Dialer:        N.SystemDialer,
				Logger:        logger.NOP(),
				ServerAddress: M.SocksaddrFromNet(service.conn.LocalAddr()),
				SendBPS:       test.sendBPS,
				ReceiveBPS:    test.receiveBPS,
				Password:      password,
				TLSConfig:     &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { client.CloseWithError(context.Canceled) })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := client.offer(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if conn.brutal != test.brutal {
				t.Fatalf("the client sends with Brutal: %v, want %v", conn.brutal, test.brutal)
			}
		})
	}
}
