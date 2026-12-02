package hysteria2

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"github.com/sagernet/quic-go"
)

const statelessResetKeyInfo = "pasadizo hysteria2 stateless reset"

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
	derived, err := hkdf.Key(sha256.New, secret.Sum(nil), nil, statelessResetKeyInfo, len(quic.StatelessResetKey{}))
	if err != nil {
		// hkdf.Key fails only for a length the hash cannot give, and 32 is not one
		panic(err)
	}
	return (*quic.StatelessResetKey)(derived)
}
