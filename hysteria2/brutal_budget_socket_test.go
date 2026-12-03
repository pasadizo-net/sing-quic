//go:build unix

package hysteria2

import (
	"context"
	"crypto/tls"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	hyCC "github.com/sagernet/sing-quic/hysteria/congestion"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// TestBrutalBudgetSocketTransfer uploads through two clients over the loopback
// interface, each in a budget of its own, as two processes are. The budgets
// share a socket, so the two uploads have a half of the rate each and not the
// rate each.
func TestBrutalBudgetSocketTransfer(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("takes 4 seconds")
	}
	const (
		password = "password"
		budget   = 1_000_000 // bytes per second
	)
	directory, err := os.MkdirTemp("", "budget")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	path := filepath.Join(directory, "budget.sock")
	service := startTestService(t, newTestTLSConfig(t), "127.0.0.1:0", password)
	upload := func(name string) *Client {
		socket, err := hyCC.OpenSharedBudgetSocket(name, budget, path, logger.NOP())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { socket.Close() })
		client, err := NewClient(ClientOptions{
			Context:         context.Background(),
			Dialer:          N.SystemDialer,
			Logger:          logger.NOP(),
			ServerAddress:   M.SocksaddrFromNet(service.conn.LocalAddr()),
			SendBPS:         budget,
			Password:        password,
			TLSConfig:       &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
			BrutalBudget:    name,
			BrutalBudgetBPS: budget,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.CloseWithError(context.Canceled) })
		conn := dialTestEcho(t, client)
		conn.SetReadDeadline(time.Time{})
		go io.Copy(io.Discard, conn)
		go func() {
			buffer := make([]byte, 16<<10)
			for {
				if _, err := conn.Write(buffer); err != nil {
					return
				}
			}
		}()
		return client
	}
	clients := []*Client{upload("TestBrutalBudgetSocketTransfer-1"), upload("TestBrutalBudgetSocketTransfer-2")}
	time.Sleep(1500 * time.Millisecond)
	before := make([]uint64, len(clients))
	for i, client := range clients {
		stats, _ := client.ConnectionStats()
		before[i] = stats.BytesSent
	}
	started := time.Now()
	time.Sleep(2 * time.Second)
	var sum float64
	for i, client := range clients {
		stats, _ := client.ConnectionStats()
		rate := float64(stats.BytesSent-before[i]) / time.Since(started).Seconds()
		sum += rate
		t.Logf("upload %d: %.0f B/s", i, rate)
		if rate < 0.4*budget || rate > 0.6*budget {
			t.Errorf("upload %d sent %.0f B/s, want the half of %d", i, rate, budget)
		}
	}
	if sum < 0.9*budget || sum > 1.03*budget {
		t.Errorf("the uploads sent %.0f B/s together, want the budget of %d", sum, budget)
	}
}
