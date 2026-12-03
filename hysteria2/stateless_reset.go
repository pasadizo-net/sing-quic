package hysteria2

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"time"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
)

const (
	statelessResetKeyInfo = "pasadizo hysteria2 stateless reset"
	connectionIDKeyInfo   = "pasadizo hysteria2 connection id"

	// A verifiable connection ID is a random nonce and a MAC of it, 8 bytes each.
	verifiableConnectionIDNonceLength = 8
	verifiableConnectionIDLength      = 16

	// statelessResetWindow is how long after its start an obfuscated server
	// sends stateless resets. A client of the server before it sends a packet
	// within its keep-alive period (10 seconds) and gives up after its idle
	// timeout (30 seconds), so no client waits for a reset after that.
	statelessResetWindow = 2 * time.Minute
)

// statelessResetKey derives the key of the stateless resets (RFC 9000 section
// 10.3) from the passwords of all users, so that it is the same after a
// restart: the restarted server then answers a packet of a connection it does
// not know with the reset token the server before it gave to the client, and
// the client reconnects at once instead of after its idle timeout.
//
// Who knows the key can make the reset of any connection whose connection ID it
// sees. No user can compute it on a server with more users, because it takes
// every password, and an observer has none of them. It returns nil without
// users, and the caller then takes a random key.
//
// A change of the users changes the key. The resets of the first start after
// it are not recognized, and those clients wait for their idle timeout, as all
// did with a random key.
func statelessResetKey[U comparable](userMap map[string]U) *quic.StatelessResetKey {
	if len(userMap) == 0 {
		return nil
	}
	return (*quic.StatelessResetKey)(deriveUserKey(userMap, statelessResetKeyInfo))
}

// deriveUserKey derives a key of 32 bytes for one use, named by info, from the
// passwords of all users.
func deriveUserKey[U comparable](userMap map[string]U, info string) []byte {
	passwords := make([]string, 0, len(userMap))
	for password := range userMap {
		passwords = append(passwords, password)
	}
	slices.Sort(passwords)
	secret := sha256.New()
	for _, password := range passwords {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(password)))
		secret.Write(length[:])
		secret.Write([]byte(password))
	}
	derived, err := hkdf.Key(sha256.New, secret.Sum(nil), nil, info, len(quic.StatelessResetKey{}))
	if err != nil {
		// hkdf.Key fails only for a length the hash cannot give, and 32 is not one
		panic(err)
	}
	return derived
}

// configureStatelessReset sets the stateless resets of a server.
//
// Without obfuscation the server answers every short header packet of a
// connection it does not know, as a QUIC server does.
//
// With obfuscation (options.PacketCodec) it must not: Salamander and Gecko
// take every datagram, so it would answer one in four datagrams of random
// bytes, and that shows the server to an active probe. There the server makes
// connection IDs it can recognize after a restart (verifiableConnectionIDs),
// and answers only a packet to such a connection ID, and only for
// statelessResetWindow after its start. A server without users has no key to
// recognize them with and sends no reset, as before.
func configureStatelessReset[U comparable](options *qtls.ListenOptions, userMap map[string]U, now time.Time) {
	options.StatelessResetKey = statelessResetKey(userMap)
	if options.PacketCodec == nil {
		options.StatelessReset = true
		return
	}
	if options.StatelessResetKey == nil {
		return
	}
	connectionIDs := newVerifiableConnectionIDs(userMap)
	deadline := now.Add(statelessResetWindow)
	options.StatelessReset = true
	options.ConnectionIDGenerator = connectionIDs
	options.VerifyStatelessResetConnectionID = func(connectionID quic.ConnectionID) bool {
		return time.Now().Before(deadline) && connectionIDs.Verify(connectionID)
	}
}

// verifiableConnectionIDs makes the connection IDs of an obfuscated server, and
// tells after a restart whether a connection ID is one of them.
//
// A connection ID is 8 random bytes and the first 8 bytes of their HMAC-SHA256.
// The key comes from the passwords of all users, as the stateless reset key
// does, with another HKDF info, so it is the same after a restart and nobody
// without all passwords has it.
//
// Without the key the MAC is not to tell from random bytes, and the nonce is
// new for each connection ID, so the connection IDs of one connection are no
// more linkable than random ones. On the wire they are inside the obfuscation
// anyway.
//
// A datagram of random bytes passes Verify with a probability of 2^-64.
type verifiableConnectionIDs struct {
	key []byte
}

var _ quic.ConnectionIDGenerator = (*verifiableConnectionIDs)(nil)

func newVerifiableConnectionIDs[U comparable](userMap map[string]U) *verifiableConnectionIDs {
	return &verifiableConnectionIDs{key: deriveUserKey(userMap, connectionIDKeyInfo)}
}

func (g *verifiableConnectionIDs) mac(connectionID []byte) []byte {
	mac := hmac.New(sha256.New, g.key)
	mac.Write(connectionID[:verifiableConnectionIDNonceLength])
	return mac.Sum(nil)[:verifiableConnectionIDLength-verifiableConnectionIDNonceLength]
}

func (g *verifiableConnectionIDs) GenerateConnectionID() (quic.ConnectionID, error) {
	var connectionID [verifiableConnectionIDLength]byte
	_, err := rand.Read(connectionID[:verifiableConnectionIDNonceLength])
	if err != nil {
		return quic.ConnectionID{}, err
	}
	copy(connectionID[verifiableConnectionIDNonceLength:], g.mac(connectionID[:]))
	return quic.ConnectionIDFromBytes(connectionID[:]), nil
}

func (g *verifiableConnectionIDs) ConnectionIDLen() int {
	return verifiableConnectionIDLength
}

// Verify reports whether a server with the same users made the connection ID.
func (g *verifiableConnectionIDs) Verify(connectionID quic.ConnectionID) bool {
	if connectionID.Len() != verifiableConnectionIDLength {
		return false
	}
	return hmac.Equal(connectionID.Bytes()[verifiableConnectionIDNonceLength:], g.mac(connectionID.Bytes()))
}
