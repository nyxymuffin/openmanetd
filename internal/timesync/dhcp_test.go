package timesync_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

func TestEnsureDHCPNTPOption(t *testing.T) {
	tests := []struct {
		name        string
		opts        map[string][]string
		want        []string
		wantChanged bool
	}{
		{
			name:        "added to a pool with no options",
			opts:        map[string][]string{"interface": {"ahwlan"}},
			want:        []string{"42,0.0.0.0"},
			wantChanged: true,
		},
		{
			name:        "existing options kept",
			opts:        map[string][]string{"interface": {"ahwlan"}, "dhcp_option": {"3", "6"}},
			want:        []string{"3", "6", "42,0.0.0.0"},
			wantChanged: true,
		},
		{
			name: "already present",
			opts: map[string][]string{"interface": {"ahwlan"}, "dhcp_option": {"42,0.0.0.0"}},
			want: []string{"42,0.0.0.0"},
		},
		{
			name: "operator's own option 42 kept alone",
			opts: map[string][]string{"interface": {"ahwlan"}, "dhcp_option": {"42,10.41.0.1"}},
			want: []string{"42,10.41.0.1"},
		},
		{
			name: "named ntp-server option kept alone",
			opts: map[string][]string{"interface": {"ahwlan"}, "dhcp_option": {"option:ntp-server,10.41.0.1"}},
			want: []string{"option:ntp-server,10.41.0.1"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newFakeConfigReader()
			r.addSection("dhcp", "dhcp", "lan", map[string][]string{"interface": {"lan"}})
			r.addSection("dhcp", "dhcp", "cfg0a1b2c", tc.opts)

			changed, err := timesync.EnsureDHCPNTPOption(r, "ahwlan")
			require.NoError(t, err)
			assert.Equal(t, tc.wantChanged, changed)

			got, _ := r.Get("dhcp", "cfg0a1b2c", "dhcp_option")
			assert.Equal(t, tc.want, got)

			_, lanHas := r.Get("dhcp", "lan", "dhcp_option")
			assert.False(t, lanHas, "other pools untouched")
		})
	}
}

func TestEnsureDHCPNTPOption_noPool(t *testing.T) {
	r := newFakeConfigReader()
	r.addSection("dhcp", "dhcp", "lan", map[string][]string{"interface": {"lan"}})

	_, err := timesync.EnsureDHCPNTPOption(r, "ahwlan")
	require.ErrorIs(t, err, timesync.ErrNoDHCPPool)
}

func TestRemoveDHCPNTPOption(t *testing.T) {
	tests := []struct {
		name        string
		opts        map[string][]string
		want        []string
		wantPresent bool
		wantChanged bool
	}{
		{name: "ours removed, others kept", opts: map[string][]string{"interface": {"ahwlan"}, "dhcp_option": {"3", "42,0.0.0.0"}}, want: []string{"3"}, wantPresent: true, wantChanged: true},
		{name: "only ours removed entirely", opts: map[string][]string{"interface": {"ahwlan"}, "dhcp_option": {"42,0.0.0.0"}}, wantChanged: true},
		{name: "operator's left alone", opts: map[string][]string{"interface": {"ahwlan"}, "dhcp_option": {"42,10.41.0.1"}}, want: []string{"42,10.41.0.1"}, wantPresent: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newFakeConfigReader()
			r.addSection("dhcp", "dhcp", "ahwlan", tc.opts)

			changed, err := timesync.RemoveDHCPNTPOption(r, "ahwlan")
			require.NoError(t, err)
			assert.Equal(t, tc.wantChanged, changed)

			got, present := r.Get("dhcp", "ahwlan", "dhcp_option")
			assert.Equal(t, tc.wantPresent, present)
			assert.Equal(t, tc.want, got)
		})
	}
}
