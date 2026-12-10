package timesync

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A test cannot create a directory owned by another user without root, so
// the owner rule is checked directly.
func TestTrustedOwner(t *testing.T) {
	const root, ntp, other = 0, 123, 1000

	tests := []struct {
		name    string
		uid     int
		service []int
		want    bool
	}{
		{name: "calling user", uid: root, want: true},
		{name: "ntp user trusted", uid: ntp, service: []int{ntp}, want: true},
		{name: "ntp user not configured", uid: ntp, want: false},
		{name: "another user", uid: other, service: []int{ntp}, want: false},
		{name: "unknown owner", uid: -1, service: []int{-1}, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, trustedOwner(tc.uid, root, tc.service))
		})
	}
}
