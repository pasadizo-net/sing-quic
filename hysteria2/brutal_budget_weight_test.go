package hysteria2

import (
	"context"
	"crypto/tls"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// TestBrutalBudgetWeightTransfer uploads through two clients that share a budget
// with the weights 3 and 1, over the loopback interface, and reads what each
// connection sent from its QUIC statistics: they send 3/4 and 1/4 of the budget.
// The clients start back to back, so the second one often starts at the floor of
// the budget, with a round trip of loopback.
func TestBrutalBudgetWeightTransfer(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("takes 3 seconds")
	}
	const (
		password = "password"
		budget   = 1_000_000 // bytes per second
	)
	service := startTestService(t, newTestTLSConfig(t), "127.0.0.1:0", password)
	clients := make([]*Client, 2)
	for i, weight := range []uint32{3, 1} {
		client, err := NewClient(ClientOptions{
			Context:            context.Background(),
			Dialer:             N.SystemDialer,
			Logger:             logger.NOP(),
			ServerAddress:      M.SocksaddrFromNet(service.conn.LocalAddr()),
			SendBPS:            budget,
			Password:           password,
			TLSConfig:          &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
			BrutalBudget:       "TestBrutalBudgetWeightTransfer",
			BrutalBudgetBPS:    budget,
			BrutalBudgetWeight: weight,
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
		clients[i] = client
	}
	time.Sleep(700 * time.Millisecond)
	before := make([]uint64, len(clients))
	for i, client := range clients {
		stats, _ := client.ConnectionStats()
		before[i] = stats.BytesSent
	}
	started := time.Now()
	time.Sleep(2 * time.Second)
	rates := make([]float64, len(clients))
	for i, client := range clients {
		stats, _ := client.ConnectionStats()
		rates[i] = float64(stats.BytesSent-before[i]) / time.Since(started).Seconds()
	}
	t.Logf("uploads of weight 3 and 1: %.0f and %.0f B/s, together %.0f of %d", rates[0], rates[1], rates[0]+rates[1], budget)
	if sum := rates[0] + rates[1]; sum < 0.9*budget || sum > 1.03*budget {
		t.Errorf("the uploads sent %.0f B/s together, want the budget of %d", sum, budget)
	}
	if rates[0] < 0.65*budget || rates[0] > 0.8*budget {
		t.Errorf("the upload of weight 3 sent %.0f B/s, want 3/4 of %d", rates[0], budget)
	}
	if rates[1] < 0.2*budget || rates[1] > 0.3*budget {
		t.Errorf("the upload of weight 1 sent %.0f B/s, want 1/4 of %d", rates[1], budget)
	}
}

// A weight without a budget is an error.
func TestBrutalBudgetWeightNeedsABudget(t *testing.T) {
	t.Parallel()
	_, err := NewClient(ClientOptions{
		Context:            context.Background(),
		Dialer:             N.SystemDialer,
		Logger:             logger.NOP(),
		TLSConfig:          &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
		BrutalBudgetWeight: 4,
	})
	if err == nil {
		t.Error("a client with a weight and no budget")
	}
	_, err = NewService[int](ServiceOptions{
		Context:            context.Background(),
		Logger:             logger.NOP(),
		TLSConfig:          &testTLSConfig{config: newTestTLSConfig(t)},
		Handler:            testEchoHandler{},
		BrutalBudgetWeight: 4,
	})
	if err == nil {
		t.Error("a service with a weight and no budget")
	}
}
