package hysteria2

import (
	"context"
	"errors"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// A MultipathPath is a network path the client adds to its QUIC connection with the
// multipath extension of RFC 10069, besides the path its Dialer opens: for example a
// dialer bound to a second network interface. The server needs ServiceOptions.Multipath.
type MultipathPath struct {
	// Name identifies the path in logs.
	Name   string
	Dialer N.Dialer
	// Backup marks the path as a backup path: neither endpoint sends on it while
	// another path works.
	Backup bool
	// SendBPS is the bandwidth Brutal sends at on this path, if the client uses Brutal,
	// at most the connection's. If zero, the path uses BBR: Brutal never backs off, so
	// the connection's bandwidth on every path would send it several times over.
	SendBPS uint64
}

const (
	multipathOpenTimeout = 10 * time.Second
	// A path that failed is opened again after this delay, doubled on each failure up to the maximum.
	multipathRetryDelay    = 2 * time.Second
	multipathRetryDelayMax = time.Minute
)

func checkMultipathOptions(options ClientOptions) error {
	if len(options.MultipathPaths) == 0 {
		return nil
	}
	switch {
	case len(options.ServerPorts) > 0:
		return E.New("multipath and port hopping are mutually exclusive")
	case options.RealmOptions != nil:
		return E.New("multipath and realm are mutually exclusive")
	case options.ChromeParrot:
		return E.New("multipath and chrome_parrot are mutually exclusive")
	}
	for i, path := range options.MultipathPaths {
		if path.Dialer == nil {
			return E.New("multipath path ", i, ": missing dialer")
		}
	}
	return nil
}

// openPaths keeps the configured paths open on the connection while it is open.
// newCC creates the congestion controller of a path from its send bandwidth.
func (c *Client) openPaths(conn *clientQUICConnection, newCC func(sendBPS uint64) congestion.CongestionControl) {
	for _, path := range c.multipathPaths {
		go c.keepPathOpen(conn, path, newCC)
	}
}

func (c *Client) keepPathOpen(conn *clientQUICConnection, path MultipathPath, newCC func(sendBPS uint64) congestion.CongestionControl) {
	ctx := conn.quicConn.Context()
	delay := multipathRetryDelay
	for {
		if !c.usePath(ctx, conn, path, newCC(path.SendBPS), &delay) {
			return
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return
		}
		delay = min(2*delay, multipathRetryDelayMax)
	}
}

// usePath opens the path with the congestion controller and waits until the path
// or the connection closes. It reports whether the path is to be opened again.
func (c *Client) usePath(ctx context.Context, conn *clientQUICConnection, path MultipathPath, cc congestion.CongestionControl, delay *time.Duration) bool {
	if closer, isCloser := cc.(interface{ Close() }); isCloser {
		// A Brutal sender gives its share back to its budget.
		defer closer.Close()
	}
	opened, err := c.openPath(ctx, conn.quicConn, path, cc)
	if err != nil {
		if ctx.Err() != nil {
			return false
		}
		if errors.Is(err, quic.ErrMultipathNotNegotiated) {
			c.logger.Warn("multipath: the server does not support multipath, path ", path.Name, " is not used")
			return false
		}
		c.logger.Debug("multipath: open path ", path.Name, ": ", err)
		return true
	}
	c.logger.Debug("multipath: opened path ", path.Name, " as path ", opened.ID())
	*delay = multipathRetryDelay
	select {
	case <-opened.Done():
		c.logger.Debug("multipath: path ", path.Name, " closed: ", opened.Err())
		return true
	case <-ctx.Done():
		return false
	}
}

func (c *Client) openPath(ctx context.Context, quicConn *quic.Conn, path MultipathPath, cc congestion.CongestionControl) (*quic.MultipathPath, error) {
	ctx, cancel := context.WithTimeout(ctx, multipathOpenTimeout)
	defer cancel()
	udpConn, err := path.Dialer.DialContext(ctx, N.NetworkUDP, c.serverAddr)
	if err != nil {
		return nil, err
	}
	// The server decodes every datagram of its socket with the obfuscation codec, so
	// each path gets a codec of its own, as the first path does in offerNew.
	return quicConn.OpenPathConn(ctx, udpConn, &quic.PathOptions{Backup: path.Backup, CongestionControl: cc, PacketCodec: c.packetCodec()})
}
