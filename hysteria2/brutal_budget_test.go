package hysteria2

import (
	"context"
	"crypto/tls"
	"io"
	"testing"
	"time"

	hyCC "github.com/sagernet/sing-quic/hysteria/congestion"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// TestBrutalBudget checks that the Brutal senders of a connection are in the
// budgets of the client and of the service while the connection is open, and out
// of them when it closes. The sender of a path that the client adds is in the
// budget of the client too, and out of it when the path ends.
func TestBrutalBudget(t *testing.T) {
	t.Parallel()
	const (
		password     = "password"
		clientBudget = "TestBrutalBudget-client"
		serverBudget = "TestBrutalBudget-service"
	)
	service := startTestServiceWithOptions(t, ServiceOptions{
		Context:         context.Background(),
		Logger:          logger.NOP(),
		TLSConfig:       &testTLSConfig{config: newTestTLSConfig(t)},
		Handler:         testEchoHandler{},
		BrutalBudget:    serverBudget,
		BrutalBudgetBPS: 3_000_000,
	}, "127.0.0.1:0", password)
	client, err := NewClient(ClientOptions{
		Context:         context.Background(),
		Dialer:          N.SystemDialer,
		Logger:          logger.NOP(),
		ServerAddress:   M.SocksaddrFromNet(service.conn.LocalAddr()),
		SendBPS:         1_000_000,
		ReceiveBPS:      1_000_000,
		Password:        password,
		TLSConfig:       &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
		BrutalBudget:    clientBudget,
		BrutalBudgetBPS: 2_000_000,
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
	if !conn.brutal {
		t.Fatal("the client does not send with Brutal")
	}
	requireBudgetSenders(t, clientBudget, 1, 2_000_000)
	requireBudgetSenders(t, serverBudget, 1, 3_000_000)

	// The sender of an added path, as offerNew makes it. This connection has no
	// multipath, so the path does not open, and usePath must close the sender.
	pathSender := hyCC.NewBrutalSenderWithOptions(500_000, conn.quicConn.InitialPacketSize(), client.brutalOptions())
	requireBudgetSenders(t, clientBudget, 2, 2_000_000)
	delay := multipathRetryDelay
	if client.usePath(conn.quicConn.Context(), conn, MultipathPath{Name: "second", Dialer: N.SystemDialer}, pathSender, &delay) {
		t.Error("a path without multipath is to be opened again")
	}
	requireBudgetSenders(t, clientBudget, 1, 2_000_000)

	client.CloseWithError(context.Canceled)
	requireBudgetSenders(t, clientBudget, 0, 0)
	requireBudgetSenders(t, serverBudget, 0, 0)
}

// requireBudgetSenders waits until the budget has the number of senders.
func requireBudgetSenders(t *testing.T, name string, senders int, rate uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		stats, _ := hyCC.LookupSharedBudget(name)
		if stats.Senders == senders && stats.Rate == rate {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("budget %s has %d senders and a rate of %d B/s, want %d senders and %d B/s", name, stats.Senders, stats.Rate, senders, rate)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestBrutalBudgetTransfer uploads through two clients that share a budget, over
// the loopback interface, and reads what each connection sent from its QUIC
// statistics: one upload has the budget, two have a half each, and the one that
// stays has the budget again.
func TestBrutalBudgetTransfer(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("takes 8 seconds")
	}
	const (
		password = "password"
		budget   = 1_000_000 // bytes per second
	)
	service := startTestService(t, newTestTLSConfig(t), "127.0.0.1:0", password)
	type upload struct {
		client *Client
		stop   chan struct{}
	}
	start := func() *upload {
		client, err := NewClient(ClientOptions{
			Context:         context.Background(),
			Dialer:          N.SystemDialer,
			Logger:          logger.NOP(),
			ServerAddress:   M.SocksaddrFromNet(service.conn.LocalAddr()),
			SendBPS:         budget,
			Password:        password,
			TLSConfig:       &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
			BrutalBudget:    "TestBrutalBudgetTransfer",
			BrutalBudgetBPS: budget,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.CloseWithError(context.Canceled) })
		conn := dialTestEcho(t, client)
		conn.SetReadDeadline(time.Time{})
		go io.Copy(io.Discard, conn)
		stop := make(chan struct{})
		go func() {
			buffer := make([]byte, 16<<10)
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, err := conn.Write(buffer)
				if err != nil {
					return
				}
			}
		}()
		return &upload{client, stop}
	}
	// rates gives what each upload sent in the time, in bytes per second.
	rates := func(duration time.Duration, uploads ...*upload) []float64 {
		before := make([]uint64, len(uploads))
		for i, upload := range uploads {
			stats, _ := upload.client.ConnectionStats()
			before[i] = stats.BytesSent
		}
		started := time.Now()
		time.Sleep(duration)
		result := make([]float64, len(uploads))
		for i, upload := range uploads {
			stats, _ := upload.client.ConnectionStats()
			result[i] = float64(stats.BytesSent-before[i]) / time.Since(started).Seconds()
		}
		return result
	}
	const settle = 700 * time.Millisecond

	first := start()
	time.Sleep(settle)
	alone := rates(1500*time.Millisecond, first)
	t.Logf("one upload: %.0f B/s of %d", alone[0], budget)
	if alone[0] < 0.9*budget || alone[0] > 1.03*budget {
		t.Errorf("one upload sent %.0f B/s, want the budget of %d", alone[0], budget)
	}

	second := start()
	time.Sleep(settle)
	both := rates(2*time.Second, first, second)
	t.Logf("two uploads: %.0f and %.0f B/s, together %.0f of %d", both[0], both[1], both[0]+both[1], budget)
	if sum := both[0] + both[1]; sum < 0.9*budget || sum > 1.03*budget {
		t.Errorf("two uploads sent %.0f B/s together, want the budget of %d", sum, budget)
	}
	for _, rate := range both {
		if rate < 0.4*budget || rate > 0.6*budget {
			t.Errorf("an upload sent %.0f B/s beside another, want the half of %d", rate, budget)
		}
	}

	close(first.stop)
	time.Sleep(settle)
	after := rates(1500*time.Millisecond, first, second)
	t.Logf("the first upload stopped: %.0f and %.0f B/s", after[0], after[1])
	if after[1] < 0.9*budget || after[0]+after[1] > 1.03*budget {
		t.Errorf("the upload that stayed sent %.0f B/s, want the budget of %d", after[1], budget)
	}
}

func TestBrutalBudgetOptions(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		rate uint64
		ok   bool
	}{
		{"", 0, true},
		{"house", 1000, true},
		{"house", 0, false},
		{"", 1000, false},
	} {
		_, err := NewClient(ClientOptions{
			Context:         context.Background(),
			Dialer:          N.SystemDialer,
			Logger:          logger.NOP(),
			TLSConfig:       &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
			BrutalBudget:    test.name,
			BrutalBudgetBPS: test.rate,
		})
		if (err == nil) != test.ok {
			t.Errorf("client with the budget %q at %d B/s: %v", test.name, test.rate, err)
		}
		_, err = NewService[int](ServiceOptions{
			Context:         context.Background(),
			Logger:          logger.NOP(),
			TLSConfig:       &testTLSConfig{config: newTestTLSConfig(t)},
			Handler:         testEchoHandler{},
			BrutalBudget:    test.name,
			BrutalBudgetBPS: test.rate,
		})
		if (err == nil) != test.ok {
			t.Errorf("service with the budget %q at %d B/s: %v", test.name, test.rate, err)
		}
	}
}
