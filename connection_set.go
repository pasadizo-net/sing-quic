package qtls

import (
	"context"
	"sync"

	"github.com/sagernet/quic-go"
)

// ConnectionSet holds the QUIC connections that a server accepted and that
// are still open. A connection leaves the set when it closes.
type ConnectionSet struct {
	access      sync.Mutex
	connections map[*quic.Conn]struct{}
}

// Add puts the connection in the set until it closes.
func (s *ConnectionSet) Add(connection *quic.Conn) {
	s.access.Lock()
	if s.connections == nil {
		s.connections = make(map[*quic.Conn]struct{})
	}
	s.connections[connection] = struct{}{}
	s.access.Unlock()
	context.AfterFunc(connection.Context(), func() {
		s.access.Lock()
		delete(s.connections, connection)
		s.access.Unlock()
	})
}

// Stats returns the statistics of each connection in the set. The counters
// belong to one connection: those of a connection that closed are gone.
func (s *ConnectionSet) Stats() []quic.ConnectionStats {
	s.access.Lock()
	connections := make([]*quic.Conn, 0, len(s.connections))
	for connection := range s.connections {
		connections = append(connections, connection)
	}
	s.access.Unlock()
	stats := make([]quic.ConnectionStats, 0, len(connections))
	for _, connection := range connections {
		stats = append(stats, connection.ConnectionStats())
	}
	return stats
}
