package openmanet

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/espgroup"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
)

type fakeGroupRecordLoader struct {
	err error
	rec macsecgroup.Record
}

func (f fakeGroupRecordLoader) Load() (macsecgroup.Record, error) { return f.rec, f.err }

func TestPlanESPGuard(t *testing.T) {
	mesh := netip.MustParsePrefix("10.41.0.0/16")
	on := fakeGroupRecordLoader{rec: macsecgroup.Record{Name: "alpha", Enabled: true}}

	tests := []struct {
		name     string
		groups   fakeGroupRecordLoader
		cfg      map[string]any
		meshAddr string
		want     espgroup.Guard
		wantOK   bool
		wantErr  bool
	}{
		{
			name:     "MIND: the node block, own address let through",
			groups:   on,
			cfg:      map[string]any{"mind.enable": true, "blos.advertisedMeshSubnet": "10.41.0.0/16"},
			meshAddr: "10.41.3.7/16",
			want: espgroup.Guard{
				Mesh: mesh, Block: netip.MustParsePrefix("10.41.0.0/20"), Local: netip.MustParseAddr("10.41.3.7"),
			},
			wantOK: true,
		},
		{
			name:     "no MIND: the whole mesh subnet",
			groups:   on,
			cfg:      map[string]any{"mind.enable": false, "blos.advertisedMeshSubnet": "10.41.0.0/16"},
			meshAddr: "10.41.3.7",
			want:     espgroup.Guard{Mesh: mesh, Block: mesh, Local: netip.MustParseAddr("10.41.3.7")},
			wantOK:   true,
		},
		{
			name:     "MIND on a subnet it cannot use: the whole mesh subnet",
			groups:   on,
			cfg:      map[string]any{"mind.enable": true, "blos.advertisedMeshSubnet": "10.41.0.0/24"},
			meshAddr: "",
			want:     espgroup.Guard{Mesh: netip.MustParsePrefix("10.41.0.0/24"), Block: netip.MustParsePrefix("10.41.0.0/24")},
			wantOK:   true,
		},
		{
			name:     "address outside the mesh ignored",
			groups:   on,
			cfg:      map[string]any{"mind.enable": true, "blos.advertisedMeshSubnet": "10.41.0.0/16"},
			meshAddr: "192.168.1.1",
			want:     espgroup.Guard{Mesh: mesh, Block: netip.MustParsePrefix("10.41.0.0/20")},
			wantOK:   true,
		},
		{
			name:   "group off: nothing",
			groups: fakeGroupRecordLoader{rec: macsecgroup.Record{Name: "alpha"}},
			cfg:    map[string]any{"blos.advertisedMeshSubnet": "10.41.0.0/16"},
		},
		{
			name:   "no group: nothing",
			groups: fakeGroupRecordLoader{err: macsecgroup.ErrNotFound},
			cfg:    map[string]any{"blos.advertisedMeshSubnet": "10.41.0.0/16"},
		},
		{
			name:    "unreadable group",
			groups:  fakeGroupRecordLoader{err: errors.New("disk")},
			cfg:     map[string]any{"blos.advertisedMeshSubnet": "10.41.0.0/16"},
			wantErr: true,
		},
		{
			name:    "no mesh subnet",
			groups:  on,
			cfg:     map[string]any{"blos.advertisedMeshSubnet": "fd00::/64"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := PlanESPGuard(mindConfig(tc.cfg), tc.groups, tc.meshAddr)
			if tc.wantErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}
