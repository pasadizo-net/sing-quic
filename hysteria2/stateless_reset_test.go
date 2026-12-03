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

// TestStatelessResetWithPacketCodec checks the two facts behind the resets of
// an obfuscated server. quic-go does send a reset through the packet codec, so
// it is not a QUIC packet in the clear. But the codecs take every datagram, so
// a transport with only a key answers a datagram of random bytes that happens
// to look like a short header packet: the service must not, and answers only a
// connection ID it made (the tests below).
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

const testObfsPassword = "obfs"

var testObfsTypes = []string{ObfsTypeSalamander, ObfsTypeGecko}

func newTestCodec(obfsType string) quic.PacketCodec {
	if obfsType == ObfsTypeGecko {
		return NewGeckoCodec([]byte(testObfsPassword), geckoDefaultMinPacketSize, geckoDefaultMaxPacketSize)
	}
	return NewSalamanderCodec([]byte(testObfsPassword))
}

func startTestObfsService(t *testing.T, obfsType string, tlsConfig *tls.Config, address string, passwords ...string) *testService {
	t.Helper()
	options := ServiceOptions{
		Context:   context.Background(),
		Logger:    logger.NOP(),
		TLSConfig: &testTLSConfig{config: tlsConfig.Clone()},
		Handler:   testEchoHandler{},
	}
	if obfsType == ObfsTypeGecko {
		options.GeckoPassword = testObfsPassword
	} else {
		options.SalamanderPassword = testObfsPassword
	}
	return startTestServiceWithOptions(t, options, address, passwords...)
}

func newTestObfsClient(t *testing.T, obfsType string, serverAddress net.Addr, password string) *Client {
	t.Helper()
	options := ClientOptions{
		Context:       context.Background(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: M.SocksaddrFromNet(serverAddress),
		Password:      password,
		TLSConfig:     &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
	}
	if obfsType == ObfsTypeGecko {
		options.GeckoPassword = testObfsPassword
	} else {
		options.SalamanderPassword = testObfsPassword
	}
	client, err := NewClient(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(net.ErrClosed) })
	return client
}

func TestVerifiableConnectionIDs(t *testing.T) {
	t.Parallel()
	users := map[string]int{"first": 1, "second": 2}
	connectionIDs := newVerifiableConnectionIDs(users)
	if connectionIDs.ConnectionIDLen() != 16 {
		t.Fatalf("connection IDs of %d bytes, want 16", connectionIDs.ConnectionIDLen())
	}
	if bytes.Equal(connectionIDs.key, statelessResetKey(users)[:]) {
		t.Fatal("the connection ID key is the stateless reset key")
	}
	afterRestart := newVerifiableConnectionIDs(map[string]int{"second": 7, "first": 8})
	otherUsers := newVerifiableConnectionIDs(map[string]int{"first": 1})
	seen := make(map[quic.ConnectionID]bool)
	for range 1000 {
		connectionID, err := connectionIDs.GenerateConnectionID()
		if err != nil {
			t.Fatal(err)
		}
		if connectionID.Len() != connectionIDs.ConnectionIDLen() {
			t.Fatalf("a connection ID of %d bytes", connectionID.Len())
		}
		if seen[connectionID] {
			t.Fatal("the same connection ID twice")
		}
		seen[connectionID] = true
		if !afterRestart.Verify(connectionID) {
			t.Fatal("a server with the same users does not know its connection ID")
		}
		if otherUsers.Verify(connectionID) {
			t.Fatal("a server with other users takes the connection ID")
		}
		// one changed bit, in the nonce or in the MAC
		changed := connectionID.Bytes()
		changed[len(seen)%len(changed)] ^= 1 << (len(seen) % 8)
		if connectionIDs.Verify(quic.ConnectionIDFromBytes(changed)) {
			t.Fatal("a changed connection ID passes")
		}
	}
	for range 100000 {
		random := make([]byte, 16)
		rand.Read(random)
		if connectionIDs.Verify(quic.ConnectionIDFromBytes(random)) {
			t.Fatal("a random connection ID passes")
		}
	}
	for _, length := range []int{0, 4, 8, 15, 17, 20} {
		if connectionIDs.Verify(quic.ConnectionIDFromBytes(make([]byte, length))) {
			t.Fatalf("a connection ID of %d bytes passes", length)
		}
	}
}

// TestConfigureStatelessReset checks which server sends which resets.
func TestConfigureStatelessReset(t *testing.T) {
	t.Parallel()
	users := map[string]int{"password": 1}
	connectionID, err := newVerifiableConnectionIDs(users).GenerateConnectionID()
	if err != nil {
		t.Fatal(err)
	}

	var plain qtls.ListenOptions
	configureStatelessReset(&plain, users, time.Now())
	if !plain.StatelessReset || plain.StatelessResetKey == nil || *plain.StatelessResetKey != *statelessResetKey(users) {
		t.Fatal("a server without obfuscation does not have the stateless reset key of its users")
	}
	if plain.ConnectionIDGenerator != nil || plain.VerifyStatelessResetConnectionID != nil {
		t.Fatal("a server without obfuscation got other connection IDs")
	}

	obfuscated := qtls.ListenOptions{PacketCodec: newTestCodec(ObfsTypeSalamander)}
	configureStatelessReset(&obfuscated, users, time.Now())
	if !obfuscated.StatelessReset || obfuscated.StatelessResetKey == nil || *obfuscated.StatelessResetKey != *statelessResetKey(users) {
		t.Fatal("an obfuscated server does not have the stateless reset key of its users")
	}
	if obfuscated.ConnectionIDGenerator == nil || obfuscated.VerifyStatelessResetConnectionID == nil {
		t.Fatal("an obfuscated server with a stateless reset key answers every connection ID")
	}
	if !obfuscated.VerifyStatelessResetConnectionID(connectionID) {
		t.Fatal("an obfuscated server does not reset its own connection ID")
	}
	if obfuscated.VerifyStatelessResetConnectionID(quic.ConnectionIDFromBytes(make([]byte, 16))) {
		t.Fatal("an obfuscated server resets a connection ID it did not make")
	}

	// the same server, long enough after its start
	late := qtls.ListenOptions{PacketCodec: newTestCodec(ObfsTypeSalamander)}
	configureStatelessReset(&late, users, time.Now().Add(-statelessResetWindow))
	if late.VerifyStatelessResetConnectionID(connectionID) {
		t.Fatal("an obfuscated server still sends resets after the window")
	}

	noUsers := qtls.ListenOptions{PacketCodec: newTestCodec(ObfsTypeSalamander)}
	configureStatelessReset(&noUsers, map[string]int{}, time.Now())
	if noUsers.StatelessReset || noUsers.StatelessResetKey != nil {
		t.Fatal("an obfuscated server without users sends resets")
	}
}

// TestStatelessResetAfterRestartWithObfuscation is TestStatelessResetAfterRestart
// for a server with Salamander or Gecko: the restarted server knows the
// connection ID of its client's packet as one it made, and resets it.
func TestStatelessResetAfterRestartWithObfuscation(t *testing.T) {
	t.Parallel()
	for _, obfsType := range testObfsTypes {
		t.Run(obfsType, func(t *testing.T) {
			t.Parallel()
			const password = "password"
			tlsConfig := newTestTLSConfig(t)
			first := startTestObfsService(t, obfsType, tlsConfig, "127.0.0.1:0", password)
			serverAddress := first.conn.LocalAddr().(*net.UDPAddr)
			client := newTestObfsClient(t, obfsType, serverAddress, password)

			conn := dialTestEcho(t, client)
			first.kill()
			startTestObfsService(t, obfsType, tlsConfig, serverAddress.String(), password)

			_, err := conn.Write([]byte("ping"))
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

			// See TestStatelessResetAfterRestart for the loop.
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
		})
	}
}

// TestStatelessResetNotAfterUserChangeWithObfuscation is the control: the
// restarted server has other users, so it does not know the connection ID of
// the client's packets, and it sends nothing at all.
func TestStatelessResetNotAfterUserChangeWithObfuscation(t *testing.T) {
	t.Parallel()
	for _, obfsType := range testObfsTypes {
		t.Run(obfsType, func(t *testing.T) {
			t.Parallel()
			const password = "password"
			tlsConfig := newTestTLSConfig(t)
			first := startTestObfsService(t, obfsType, tlsConfig, "127.0.0.1:0", password)
			serverAddress := first.conn.LocalAddr().(*net.UDPAddr)
			client := newTestObfsClient(t, obfsType, serverAddress, password)

			conn := dialTestEcho(t, client)
			first.kill()
			second := startTestObfsService(t, obfsType, tlsConfig, serverAddress.String(), password, "another password")

			_, err := conn.Write([]byte("ping"))
			if err != nil {
				t.Fatal("write after the restart: ", err)
			}
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, err = conn.Read(make([]byte, 4))
			var resetErr *quic.StatelessResetError
			if errors.As(err, &resetErr) {
				t.Fatal("a server with other users reset the connection")
			}
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				t.Fatalf("read after the restart: %v, want the read deadline", err)
			}
			conn.Close()
			if second.conn.received.Load() == 0 {
				t.Fatal("no packet of the client reached the restarted server")
			}
			if sent := second.conn.sent.Load(); sent != 0 {
				t.Fatalf("a server with other users sent %d datagrams to a client of the server before it", sent)
			}
		})
	}
}

// TestStatelessResetSilentToProbes sends datagrams that no client of the server
// made to a just started obfuscated server, which is when it sends resets, and
// checks that it answers none of them. Then it checks that the same socket does
// get the reset of a connection ID the server made, so the silence is not a
// server that answers nothing.
func TestStatelessResetSilentToProbes(t *testing.T) {
	t.Parallel()
	const (
		password      = "password"
		probesPerSize = 400
	)
	// from one byte more than quic-go answers, to a full packet
	sizes := []int{51, 64, 100, 300, 700, 1200}
	for _, obfsType := range testObfsTypes {
		t.Run(obfsType, func(t *testing.T) {
			t.Parallel()
			service := startTestObfsService(t, obfsType, newTestTLSConfig(t), "127.0.0.1:0", password)
			prober, err := net.Dial("udp", service.conn.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer prober.Close()
			codec := newTestCodec(obfsType)
			write := func(datagram []byte) error {
				_, err := prober.Write(datagram)
				return err
			}

			var probes int64
			for _, size := range sizes {
				for i := range probesPerSize {
					// A prober without the obfuscation password: random bytes.
					datagram := make([]byte, size)
					rand.Read(datagram)
					err = write(datagram)
					if err != nil {
						t.Fatal(err)
					}
					// A prober with the obfuscation password and no user
					// password: a short header packet of a random connection.
					packet := make([]byte, size)
					rand.Read(packet)
					packet[0] = packet[0]&0x3f | 0x40
					err = codec.Encode(packet, write)
					if err != nil {
						t.Fatal(err)
					}
					probes += 2
					if i%20 == 0 {
						time.Sleep(time.Millisecond) // keep the server's socket buffer from overflowing
					}
				}
			}
			reply := make([]byte, 2048)
			prober.SetReadDeadline(time.Now().Add(time.Second))
			n, err := prober.Read(reply)
			if err == nil {
				t.Fatalf("the server answered a probe with %d bytes", n)
			}
			// The kernel drops some datagrams when the socket buffer of the
			// server is full, also on loopback, so not every probe arrives.
			if received := service.conn.received.Load(); received < probes*9/10 {
				t.Fatalf("%d of %d probes reached the server", received, probes)
			}
			if sent := service.conn.sent.Load(); sent != 0 {
				t.Fatalf("the server sent %d datagrams for %d probes", sent, probes)
			}

			// A connection ID of a server with other users is a probe too.
			users := map[string]int{password: 0}
			shortHeaderPacket := func(connectionID quic.ConnectionID) []byte {
				packet := make([]byte, 100)
				rand.Read(packet)
				packet[0] = packet[0]&0x3f | 0x40
				copy(packet[1:], connectionID.Bytes())
				return packet
			}
			foreign, err := newVerifiableConnectionIDs(map[string]int{"another password": 0}).GenerateConnectionID()
			if err != nil {
				t.Fatal(err)
			}
			err = codec.Encode(shortHeaderPacket(foreign), write)
			if err != nil {
				t.Fatal(err)
			}
			prober.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			n, err = prober.Read(reply)
			if err == nil {
				t.Fatalf("the server answered a connection ID of other users with %d bytes", n)
			}

			// The connection ID of a client of the server before this one.
			own, err := newVerifiableConnectionIDs(users).GenerateConnectionID()
			if err != nil {
				t.Fatal(err)
			}
			err = codec.Encode(shortHeaderPacket(own), write)
			if err != nil {
				t.Fatal(err)
			}
			prober.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err = prober.Read(reply)
			if err != nil {
				t.Fatal("no stateless reset for a connection ID of the server: ", err)
			}
			mac := hmac.New(sha256.New, statelessResetKey(users)[:])
			mac.Write(own.Bytes())
			token := mac.Sum(nil)[:16]
			if bytes.Contains(reply[:n], token) {
				t.Fatal("the stateless reset token left in the clear")
			}
			decoded, ok := newTestCodec(obfsType).Decode(reply[:n], nil)
			if !ok || !bytes.HasSuffix(decoded, token) {
				t.Fatal("the answer is not the stateless reset of the connection ID, in the packet codec")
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
	muted    atomic.Bool
	received atomic.Int64 // datagrams read
	sent     atomic.Int64 // datagrams written
}

func (c *testPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.received.Add(1)
	}
	return n, addr, err
}

func (c *testPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.muted.Load() {
		return len(p), nil
	}
	c.sent.Add(1)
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
