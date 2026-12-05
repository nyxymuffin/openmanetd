package timesync_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

func TestEnsureNTPServer(t *testing.T) {
	tests := []struct {
		name        string
		seed        func(*fakeConfigReader)
		wantChanged bool
	}{
		{
			name: "stock pool servers are removed and server enabled",
			seed: func(r *fakeConfigReader) {
				r.addSection("system", "timeserver", "ntp", map[string][]string{
					"enabled": {"1"}, "enable_server": {"0"},
					"server": {"0.lede.pool.ntp.org", "1.lede.pool.ntp.org"},
				})
			},
			wantChanged: true,
		},
		{
			name:        "missing section is created",
			seed:        func(_ *fakeConfigReader) {},
			wantChanged: true,
		},
		{
			name: "already configured is left alone",
			seed: func(r *fakeConfigReader) {
				r.addSection("system", "timeserver", "ntp", map[string][]string{"enabled": {"1"}, "enable_server": {"1"}})
			},
		},
		{
			name: "disabled ntp is enabled",
			seed: func(r *fakeConfigReader) {
				r.addSection("system", "timeserver", "ntp", map[string][]string{"enabled": {"0"}, "enable_server": {"1"}})
			},
			wantChanged: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newFakeConfigReader()
			tc.seed(r)

			changed, err := timesync.EnsureNTPServer(r)
			require.NoError(t, err)
			assert.Equal(t, tc.wantChanged, changed)

			if tc.wantChanged {
				assert.Equal(t, 1, r.commitCount())
			} else {
				assert.Zero(t, r.commitCount())
			}

			v, _ := r.Get("system", "ntp", "enabled")
			assert.Equal(t, []string{"1"}, v)
			v, _ = r.Get("system", "ntp", "enable_server")
			assert.Equal(t, []string{"1"}, v)

			_, hasServers := r.Get("system", "ntp", "server")
			assert.False(t, hasServers)

			again, err := timesync.EnsureNTPServer(r)
			require.NoError(t, err)
			assert.False(t, again, "second call is a no-op")
		})
	}
}

func TestEnsureNTPServer_errors(t *testing.T) {
	boom := errors.New("boom")

	r := newFakeConfigReader()
	r.sectionsErr = boom
	_, err := timesync.EnsureNTPServer(r)
	require.ErrorIs(t, err, boom)

	r = newFakeConfigReader()
	r.commitErr = boom
	_, err = timesync.EnsureNTPServer(r)
	require.ErrorIs(t, err, boom)
}
