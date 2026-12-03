package hysteria2

import (
	"context"
	"crypto/tls"
	"net"
	"testing"

	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// TestBBRPolicerDetectionOption checks that the option reaches the BBR
// sender of the first path and of an added path, on both sides, and that it
// is off by default.
func TestBBRPolicerDetectionOption(t *testing.T) {
	t.Parallel()
	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	store := congestion_meta2.NewCarefulResumeStore(0, "", nil)
	for _, enabled := range []bool{false, true} {
		service, err := NewService[int](ServiceOptions{
			Context:             context.Background(),
			Logger:              logger.NOP(),
			TLSConfig:           &testTLSConfig{config: newTestTLSConfig(t)},
			Handler:             testEchoHandler{},
			CarefulResume:       store,
			BBRPolicerDetection: enabled,
		})
		if err != nil {
			t.Fatal(err)
		}
		client, err := NewClient(ClientOptions{
			Context:             context.Background(),
			Dialer:              N.SystemDialer,
			Logger:              logger.NOP(),
			ServerAddress:       M.SocksaddrFromNet(peer),
			TLSConfig:           &testTLSConfig{config: &tls.Config{InsecureSkipVerify: true}},
			CarefulResume:       store,
			BBRPolicerDetection: enabled,
		})
		if err != nil {
			t.Fatal(err)
		}
		for name, options := range map[string]func(net.Addr) congestion_meta2.SenderOptions{
			"service": service.bbrOptions,
			"client":  client.bbrOptions,
		} {
			first, added := options(peer), options(nil)
			if first.PolicerDetection != enabled || added.PolicerDetection != enabled {
				t.Errorf("%s: policer detection is %v on the first path and %v on an added path, want %v",
					name, first.PolicerDetection, added.PolicerDetection, enabled)
			}
			if first.CarefulResume != store || first.RemoteAddr != net.Addr(peer) {
				t.Errorf("%s: the first path has no Careful Resume", name)
			}
			if added.CarefulResume != nil {
				t.Errorf("%s: an added path has Careful Resume", name)
			}
		}
	}
}
