package timesync_test

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

const (
	timeoutShort = 2 * time.Second
	tick         = 5 * time.Millisecond
)

func seedMesh(r *fakeConfigReader, section, device, radioType, meshID, key, disabled string) {
	r.addSection("wireless", "wifi-device", device, map[string][]string{"type": {radioType}})
	opts := map[string][]string{
		"device": {device}, "mode": {"mesh"}, "mesh_id": {meshID}, "key": {key}, "encryption": {"sae"},
	}

	if disabled != "" {
		opts["disabled"] = []string{disabled}
	}

	r.addSection("wireless", "wifi-iface", section, opts)
}

func TestReadMeshCredentials(t *testing.T) {
	tests := []struct {
		name    string
		seed    func(*fakeConfigReader)
		want    timesync.MeshCredentials
		wantErr error
	}{
		{
			name: "halow mesh preferred over an earlier 2.4 GHz mesh",
			seed: func(r *fakeConfigReader) {
				seedMesh(r, "batmesh1", "radio1", "mac80211", "backhaul", "backhaul-key", "")
				seedMesh(r, "mesh0", "radio0", "morse", "halow-mesh", "halow-key", "")
			},
			want: timesync.MeshCredentials{MeshID: "halow-mesh", Passphrase: "halow-key"},
		},
		{
			name: "first mesh by section name without halow",
			seed: func(r *fakeConfigReader) {
				seedMesh(r, "zmesh", "radio2", "mac80211", "z-mesh", "z-key", "")
				seedMesh(r, "amesh", "radio1", "mac80211", "a-mesh", "a-key", "")
			},
			want: timesync.MeshCredentials{MeshID: "a-mesh", Passphrase: "a-key"},
		},
		{
			name: "disabled halow is skipped",
			seed: func(r *fakeConfigReader) {
				seedMesh(r, "mesh0", "radio0", "morse", "halow-mesh", "halow-key", "1")
				seedMesh(r, "mesh1", "radio1", "mac80211", "other", "other-key", "")
			},
			want: timesync.MeshCredentials{MeshID: "other", Passphrase: "other-key"},
		},
		{
			name: "non-mesh ifaces are ignored",
			seed: func(r *fakeConfigReader) {
				r.addSection("wireless", "wifi-iface", "ap0", map[string][]string{"device": {"radio0"}, "mode": {"ap"}, "key": {"ap-key"}})
			},
			wantErr: timesync.ErrNoMeshIface,
		},
		{
			name:    "no ifaces",
			seed:    func(_ *fakeConfigReader) {},
			wantErr: timesync.ErrNoMeshIface,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newFakeConfigReader()
			tc.seed(r)

			got, err := timesync.ReadMeshCredentials(r)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestReadMeshSubnet(t *testing.T) {
	tests := []struct {
		name    string
		opts    map[string][]string
		want    string
		wantErr bool
	}{
		{name: "ipaddr and netmask", opts: map[string][]string{"ipaddr": {"10.41.3.7"}, "netmask": {"255.255.0.0"}}, want: "10.41.0.0/16"},
		{name: "cidr ipaddr", opts: map[string][]string{"ipaddr": {"172.20.9.1/22"}}, want: "172.20.8.0/22"},
		{name: "netmask defaults to /16", opts: map[string][]string{"ipaddr": {"10.41.0.1"}}, want: "10.41.0.0/16"},
		{name: "no ipaddr", opts: map[string][]string{"proto": {"static"}}, wantErr: true},
		{name: "ipv6 ipaddr", opts: map[string][]string{"ipaddr": {"fd00::1"}}, wantErr: true},
		{name: "bad netmask", opts: map[string][]string{"ipaddr": {"10.41.0.1"}, "netmask": {"255.0.255.0"}}, wantErr: true},
		{name: "bad cidr", opts: map[string][]string{"ipaddr": {"10.41.0.1/99"}}, wantErr: true},
		{name: "cidr /0 refused", opts: map[string][]string{"ipaddr": {"0.0.0.0/0"}}, wantErr: true},
		{name: "cidr /7 refused", opts: map[string][]string{"ipaddr": {"10.0.0.1/7"}}, wantErr: true},
		{name: "cidr /31 refused", opts: map[string][]string{"ipaddr": {"10.41.0.1/31"}}, wantErr: true},
		{name: "netmask /0 refused", opts: map[string][]string{"ipaddr": {"10.41.0.1"}, "netmask": {"0.0.0.0"}}, wantErr: true},
		{name: "cidr /8 and /30 allowed", opts: map[string][]string{"ipaddr": {"10.41.0.1/30"}}, want: "10.41.0.0/30"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newFakeConfigReader()
			r.addSection("network", "interface", "ahwlan", tc.opts)

			got, err := timesync.ReadMeshSubnet(r, "ahwlan")
			if tc.wantErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got.String())
		})
	}
}

// fakeGPSD answers one connection with the given lines after reading a query.
func fakeGPSD(t *testing.T, lines ...string) string {
	t.Helper()

	var lc net.ListenConfig

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	done := make(chan struct{})

	go func() {
		defer close(done)

		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		_, _ = bufio.NewReader(conn).ReadString('\n')
		for _, l := range lines {
			_, _ = conn.Write([]byte(l + "\n"))
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()

		<-done
	})

	return ln.Addr().String()
}

func TestGPSDHasDevice(t *testing.T) {
	version := `{"class":"VERSION","release":"3.25","rev":"3.25","proto_major":3,"proto_minor":15}`

	tests := []struct {
		name    string
		lines   []string
		want    bool
		wantErr bool
	}{
		{
			name:  "one device",
			lines: []string{version, `{"class":"DEVICES","devices":[{"class":"DEVICE","path":"/dev/ttyAMA0","driver":"NMEA0183"}]}`},
			want:  true,
		},
		{name: "no devices", lines: []string{version, `{"class":"DEVICES","devices":[]}`}},
		{name: "garbage then devices", lines: []string{"not json", `{"class":"DEVICES","devices":[{}]}`}, want: true},
		{name: "connection closes without reply", lines: []string{version}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := fakeGPSD(t, tc.lines...)

			got, err := timesync.GPSDHasDevice(context.Background(), addr)
			if tc.wantErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestGPSDHasDevice_notRunning(t *testing.T) {
	var lc net.ListenConfig

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	got, err := timesync.GPSDHasDevice(context.Background(), addr)
	require.Error(t, err)
	assert.False(t, got)
}

func TestHasPPS(t *testing.T) {
	tests := []struct {
		name    string
		sources map[string]string
		want    bool
	}{
		{name: "gpio pps", sources: map[string]string{"pps0": "pps@12.-1\n"}, want: true},
		{name: "only ktimer", sources: map[string]string{"pps0": "ktimer\n"}},
		{name: "ktimer and gpio", sources: map[string]string{"pps0": "ktimer\n", "pps1": "pps@18.-1\n"}, want: true},
		{name: "no sources", sources: map[string]string{}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()

			for src, name := range tc.sources {
				require.NoError(t, os.MkdirAll(filepath.Join(dir, src), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, src, "name"), []byte(name), 0o600))
			}

			assert.Equal(t, tc.want, timesync.HasPPS(dir))
		})
	}

	assert.False(t, timesync.HasPPS(filepath.Join(t.TempDir(), "missing")))
}
