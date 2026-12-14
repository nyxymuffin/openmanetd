//go:build integration

package espgroup

import "time"

// ExpireIdleAt runs one idle sweep as if the clock read now, so a test
// can age SAs without waiting for txIdle.
func (d *Daemon) ExpireIdleAt(now time.Time) {
	d.mu.Lock()
	r := d.run
	d.mu.Unlock()

	if r != nil {
		r.expireIdle(now)
	}
}

// Idle limits, for tests.
const (
	TxIdle = txIdle
	RxIdle = rxIdle
)
