package fne

import "time"

// SetPingIntervalForTest shortens the keepalive so tests need not wait 5 s.
func (p *Peer) SetPingIntervalForTest(d time.Duration) { p.pingInterval = d }
