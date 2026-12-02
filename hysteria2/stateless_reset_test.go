package hysteria2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

func TestStatelessResetKey(t *testing.T) {
	t.Parallel()
	key := statelessResetKey(map[string]int{"first": 1, "second": 2})
	if key == nil {
		t.Fatal("no key for a server with users")
	}
	if *key == (quic.StatelessResetKey{}) {
		t.Fatal("the key is all zero")
	}
	for name, testCase := range map[string]struct {
		userMap map[string]int
		same    bool
	}{
		"the same passwords, as after a restart": {map[string]int{"second": 7, "first": 8}, true},
		"one password of two":                    {map[string]int{"first": 1}, false},
		"the other password of two":              {map[string]int{"second": 2}, false},
		"one more password":                      {map[string]int{"first": 1, "second": 2, "third": 3}, false},
		"the passwords joined":                   {map[string]int{"firstsecond": 1}, false},
		"the passwords split at another place":   {map[string]int{"firsts": 1, "econd": 2}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			other := statelessResetKey(testCase.userMap)
			if other == nil {
				t.Fatal("no key")
			}
			if (*other == *key) != testCase.same {
				t.Fatalf("same key: %v, want %v", *other == *key, testCase.same)
			}
		})
	}
	if statelessResetKey(map[string]int{}) != nil {
		t.Fatal("a key without users")
	}
}

// TestStatelessResetAfterRestart restarts a server without a word to its
// client, as a crash or a kill does, and checks that the client's connection
// ends with a stateless reset as soon as it sends again, and that the next dial
// makes a new connection.
func TestStatelessResetAfterRestart(t *testing.T) {
	t.Parallel()
	const password = "password"
	tlsConfig := newTestTLSConfig(t)
	first := startTestService(t, tlsConfig, "127.0.0.1:0", password)
	serverAddress := first.conn.LocalAddr().(*net.UDPAddr)
	client, err := NewClient(ClientOptions{
		Context:       context.Background(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: M.SocksaddrFromNet(serverAddress),
		Password:      password,
		TLSConfig:     &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(net.ErrClosed) })

	conn := dialTestEcho(t, client)
	first.kill()
	startTestService(t, tlsConfig, serverAddress.String(), password)

	// A write is what a client with a proxied connection does next, and it is
	// well inside the idle timeout of 30 seconds.
	_, err = conn.Write([]byte("ping"))
	if err != nil {
		t.Fatal("write after the restart: ", err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Read(make([]byte, 4))
	var resetErr *quic.StatelessResetError
	if !errors.As(err, &resetErr) {
		t.Fatalf("read after the restart: %v, want a stateless reset", err)
	}
	conn.Close()

	// The read returns a moment before the client marks the connection as
	// closed, and a dial in that moment still takes the old connection.
	var redialErr error
	for range 100 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, redialErr = client.DialConn(ctx, M.ParseSocksaddrHostPort("example.org", 443))
		cancel()
		if redialErr == nil {
			break
		}
		if !errors.As(redialErr, &resetErr) {
			t.Fatal("dial after the reset: ", redialErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if redialErr != nil {
		t.Fatal("dial after the reset: ", redialErr)
	}
	checkTestEcho(t, conn)
	conn.Close()
}

// TestStatelessResetNotAfterUserChange is the control of the test above: the
// restarted server has another key, here from other users, as every restart
// had with a random key, and the client does not take its resets.
func TestStatelessResetNotAfterUserChange(t *testing.T) {
	t.Parallel()
	const password = "password"
	tlsConfig := newTestTLSConfig(t)
	first := startTestService(t, tlsConfig, "127.0.0.1:0", password)
	serverAddress := first.conn.LocalAddr().(*net.UDPAddr)
	client, err := NewClient(ClientOptions{
		Context:       context.Background(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: M.SocksaddrFromNet(serverAddress),
		Password:      password,
		TLSConfig:     &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(net.ErrClosed) })

	conn := dialTestEcho(t, client)
	first.kill()
	startTestService(t, tlsConfig, serverAddress.String(), password, "another password")

	_, err = conn.Write([]byte("ping"))
	if err != nil {
		t.Fatal("write after the restart: ", err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Read(make([]byte, 4))
	var resetErr *quic.StatelessResetError
	if errors.As(err, &resetErr) {
		t.Fatal("the client took a reset made with another key")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("read after the restart: %v, want the read deadline", err)
	}
	conn.Close()
}

// TestStatelessResetWithPacketCodec checks the two reasons an obfuscated server
// sends no stateless reset. quic-go does send a reset through the packet codec,
// so it is not a QUIC packet in the clear. But the codecs take every datagram,
// so the server would answer a datagram of random bytes that happens to look
// like a short header packet, where it answers nothing today: the service keeps
// the resets off.
func TestStatelessResetWithPacketCodec(t *testing.T) {
	t.Parallel()
	const obfsPassword = "obfs"
	for name, newCodec := range map[string]func() quic.PacketCodec{
		ObfsTypeSalamander: func() quic.PacketCodec { return NewSalamanderCodec([]byte(obfsPassword)) },
		ObfsTypeGecko: func() quic.PacketCodec {
			return NewGeckoCodec([]byte(obfsPassword), geckoDefaultMinPacketSize, geckoDefaultMaxPacketSize)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// a short header packet of a connection that the server does not know
			packet := make([]byte, 100)
			rand.Read(packet)
			packet[0] = packet[0]&0x3f | 0x40
			key := &quic.StatelessResetKey{1}
			mac := hmac.New(sha256.New, key[:])
			mac.Write(packet[1 : 1+4]) // quic-go's server connection IDs are 4 bytes long
			token := mac.Sum(nil)[:16]

			udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer udpConn.Close()
			listener, err := qtls.Listen(&testPacketConn{PacketConn: udpConn}, &testTLSConfig{config: newTestTLSConfig(t)}, &quic.Config{}, qtls.ListenOptions{
				StatelessReset:    true,
				StatelessResetKey: key,
				PacketCodec:       newCodec(),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			reply := sendTestPacket(t, udpConn.LocalAddr(), newCodec(), packet, 5*time.Second)
			if reply == nil {
				t.Fatal("no stateless reset from a transport with a key")
			}
			if bytes.Contains(reply, token) {
				t.Fatal("the stateless reset token left in the clear")
			}
			decoded, ok := newCodec().Decode(reply, nil)
			if !ok || !bytes.HasSuffix(decoded, token) {
				t.Fatal("the reply is not a stateless reset in the packet codec")
			}

			serviceOptions := ServiceOptions{
				Context:   context.Background(),
				Logger:    logger.NOP(),
				TLSConfig: &testTLSConfig{config: newTestTLSConfig(t)},
				Handler:   testEchoHandler{},
			}
			if name == ObfsTypeGecko {
				serviceOptions.GeckoPassword = obfsPassword
			} else {
				serviceOptions.SalamanderPassword = obfsPassword
			}
			service := startTestServiceWithOptions(t, serviceOptions, "127.0.0.1:0", "password")
			reply = sendTestPacket(t, service.conn.LocalAddr(), newCodec(), packet, 500*time.Millisecond)
			if reply != nil {
				t.Fatalf("an obfuscated service answered a packet of an unknown connection with %d bytes", len(reply))
			}
		})
	}
}

// sendTestPacket sends a packet in the codec and returns the datagram that
// comes back before the timeout, or nil.
func sendTestPacket(t *testing.T, address net.Addr, codec quic.PacketCodec, packet []byte, timeout time.Duration) []byte {
	t.Helper()
	conn, err := net.Dial("udp", address.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	err = codec.Encode(packet, func(datagram []byte) error {
		_, err := conn.Write(datagram)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(timeout))
	reply := make([]byte, 2048)
	n, err := conn.Read(reply)
	if err != nil {
		return nil
	}
	return reply[:n]
}

type testService struct {
	service *Service[int]
	conn    *testPacketConn
}

// kill stops the service as a crash does: no packet leaves it any more, so its
// clients do not see a CONNECTION_CLOSE, and the port is free for the next one.
func (s *testService) kill() {
	s.conn.muted.Store(true)
	s.service.Close()
	s.conn.Close()
}

func startTestService(t *testing.T, tlsConfig *tls.Config, address string, passwords ...string) *testService {
	t.Helper()
	return startTestServiceWithOptions(t, ServiceOptions{
		Context:   context.Background(),
		Logger:    logger.NOP(),
		TLSConfig: &testTLSConfig{config: tlsConfig.Clone()},
		Handler:   testEchoHandler{},
	}, address, passwords...)
}

func startTestServiceWithOptions(t *testing.T, options ServiceOptions, address string, passwords ...string) *testService {
	t.Helper()
	service, err := NewService[int](options)
	if err != nil {
		t.Fatal(err)
	}
	users := make([]int, len(passwords))
	service.UpdateUsers(users, passwords)
	udpConn, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	conn := &testPacketConn{PacketConn: udpConn}
	err = service.Start(conn)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	started := &testService{service: service, conn: conn}
	t.Cleanup(started.kill)
	return started
}

// dialTestEcho opens a proxied connection and checks that it carries data.
func dialTestEcho(t *testing.T, client *Client) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialConn(ctx, M.ParseSocksaddrHostPort("example.org", 443))
	if err != nil {
		t.Fatal("dial: ", err)
	}
	checkTestEcho(t, conn)
	return conn
}

func checkTestEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	_, err := conn.Write([]byte("ping"))
	if err != nil {
		t.Fatal("write: ", err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	response := make([]byte, 4)
	_, err = io.ReadFull(conn, response)
	if err != nil {
		t.Fatal("read: ", err)
	}
	if string(response) != "ping" {
		t.Fatalf("read %q, want the echo", response)
	}
}

// testPacketConn hides the socket's own methods from quic-go, so that every
// packet goes through WriteTo, and drops them all once it is muted.
type testPacketConn struct {
	net.PacketConn
	muted atomic.Bool
}

func (c *testPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.muted.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

type testEchoHandler struct{}

func (testEchoHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer conn.Close()
	if reporter, isReporter := conn.(interface{ HandshakeSuccess() error }); isReporter {
		err := reporter.HandshakeSuccess()
		if err != nil {
			return
		}
	}
	io.Copy(conn, conn)
}

func (testEchoHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	conn.Close()
}

type testTLSConfig struct {
	config *tls.Config
}

var _ aTLS.ServerConfig = (*testTLSConfig)(nil)

func (c *testTLSConfig) ServerName() string                  { return c.config.ServerName }
func (c *testTLSConfig) SetServerName(serverName string)     { c.config.ServerName = serverName }
func (c *testTLSConfig) NextProtos() []string                { return c.config.NextProtos }
func (c *testTLSConfig) SetNextProtos(nextProto []string)    { c.config.NextProtos = nextProto }
func (c *testTLSConfig) HandshakeTimeout() time.Duration     { return 0 }
func (c *testTLSConfig) SetHandshakeTimeout(time.Duration)   {}
func (c *testTLSConfig) STDConfig() (*aTLS.STDConfig, error) { return c.config, nil }
func (c *testTLSConfig) Client(conn net.Conn) (aTLS.Conn, error) {
	return tls.Client(conn, c.config), nil
}

func (c *testTLSConfig) Server(conn net.Conn) (aTLS.Conn, error) {
	return tls.Server(conn, c.config), nil
}
func (c *testTLSConfig) Clone() aTLS.Config { return &testTLSConfig{config: c.config.Clone()} }
func (c *testTLSConfig) Start() error       { return nil }
func (c *testTLSConfig) Close() error       { return nil }

func newTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: privateKey}}}
}
