package handlers_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	timesyncv1 "github.com/openmanet/openmanetd/internal/api/openmanet/timesync/v1"
	"github.com/openmanet/openmanetd/internal/openmanet/server/handlers"
	"github.com/openmanet/openmanetd/internal/timesync"
)

func newTimeSyncService(mgr handlers.TimeSyncStateProvider, ctl timesync.ControlStatus, ctlErr error) *handlers.TimeSyncService {
	return &handlers.TimeSyncService{
		Log:     zerolog.Nop(),
		Manager: mgr,
		QueryNTPD: func(_ context.Context) (timesync.ControlStatus, error) {
			return ctl, ctlErr
		},
	}
}

func meshClientControl() timesync.ControlStatus {
	return timesync.ControlStatus{
		Sys: timesync.SysVars{Leap: 0, Stratum: 2, RefID: "10.41.0.1", OffsetMS: -1.5, JitterMS: 0.9, RootDispMS: 12, SysPeer: 7},
		Peers: []timesync.PeerVars{
			{AssocID: 6, SrcAddr: "10.41.255.255", RefID: "INIT", Stratum: 16, Selection: timesync.SelectionReject, Broadcast: true},
			{
				AssocID: 7, SrcAddr: "10.41.0.1", RefID: "PPS", Stratum: 1, Reach: 0o377, OffsetMS: -1.5, JitterMS: 0.9,
				Selection: timesync.SelectionSysPeer, Authentic: true, Reachable: true,
			},
		},
	}
}

func TestTimeSyncService_disabled(t *testing.T) {
	svc := newTimeSyncService(nil, timesync.ControlStatus{}, nil)

	resp, err := svc.GetTimeSyncStatus(context.Background(), &timesyncv1.GetTimeSyncStatusRequest{})
	require.NoError(t, err)
	assert.False(t, resp.GetStatus().GetEnabled())
	assert.Empty(t, resp.GetStatus().GetPeers())
}

func TestTimeSyncService_meshClient(t *testing.T) {
	applied := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	mgr := &fakeTimeSyncState{state: timesync.State{Applied: applied, Role: timesync.RoleClient}}
	svc := newTimeSyncService(mgr, meshClientControl(), nil)

	resp, err := svc.GetTimeSyncStatus(context.Background(), &timesyncv1.GetTimeSyncStatusRequest{})
	require.NoError(t, err)

	st := resp.GetStatus()
	assert.True(t, st.GetEnabled())
	assert.Equal(t, timesyncv1.TimeSyncRole_TIME_SYNC_ROLE_CLIENT, st.GetRole())
	assert.False(t, st.GetBroadcasting())
	assert.Equal(t, applied, st.GetConfigApplied().AsTime())
	assert.True(t, st.GetNtpdReachable())
	assert.True(t, st.GetSynchronized())
	assert.Equal(t, timesyncv1.TimeSource_TIME_SOURCE_MESH, st.GetSource())
	assert.Equal(t, "10.41.0.1", st.GetSourceAddress())
	assert.Equal(t, uint32(2), st.GetStratum())
	assert.Equal(t, -1500*time.Microsecond, st.GetOffset().AsDuration())
	assert.Equal(t, 12*time.Millisecond, st.GetRootDispersion().AsDuration())

	require.Len(t, st.GetPeers(), 2)
	assert.Equal(t, timesyncv1.TimeSourceSelection_TIME_SOURCE_SELECTION_REJECT, st.GetPeers()[0].GetSelection())

	p := st.GetPeers()[1]
	assert.Equal(t, "10.41.0.1", p.GetAddress())
	assert.Equal(t, "PPS", p.GetReferenceId())
	assert.Equal(t, uint32(255), p.GetReach())
	assert.Equal(t, timesyncv1.TimeSourceSelection_TIME_SOURCE_SELECTION_SYSTEM_PEER, p.GetSelection())
	assert.True(t, p.GetAuthenticated())
}

func TestTimeSyncService_sources(t *testing.T) {
	tests := []struct {
		name     string
		state    timesync.State
		ctl      timesync.ControlStatus
		ctlErr   error
		wantSrc  timesyncv1.TimeSource
		wantRole timesyncv1.TimeSyncRole
		wantSync bool
		wantNTPD bool
	}{
		{
			name:     "gps node on pps",
			state:    timesync.State{Applied: time.Now(), Role: timesync.RoleGPS, PPS: true, Broadcasts: true},
			ctl:      timesync.ControlStatus{Sys: timesync.SysVars{Stratum: 1}, Peers: []timesync.PeerVars{{SrcAddr: "127.127.28.1", Selection: timesync.SelectionPPSPeer}}},
			wantSrc:  timesyncv1.TimeSource_TIME_SOURCE_PPS,
			wantRole: timesyncv1.TimeSyncRole_TIME_SYNC_ROLE_GPS,
			wantSync: true,
			wantNTPD: true,
		},
		{
			name:  "gateway on internet time is synchronized",
			state: timesync.State{Applied: time.Now(), Gateway: true, GatewayBroadcast: true, Broadcasts: true},
			ctl: timesync.ControlStatus{
				Sys:   timesync.SysVars{Stratum: 2, SysPeer: 3},
				Peers: []timesync.PeerVars{{AssocID: 3, SrcAddr: "192.0.2.10", Stratum: 1}},
			},
			wantSrc:  timesyncv1.TimeSource_TIME_SOURCE_MESH,
			wantRole: timesyncv1.TimeSyncRole_TIME_SYNC_ROLE_CLIENT,
			wantSync: true,
			wantNTPD: true,
		},
		{
			name:     "orphan is not synchronized",
			state:    timesync.State{Applied: time.Now()},
			ctl:      timesync.ControlStatus{Sys: timesync.SysVars{Stratum: 10, RefID: "127.0.0.1"}},
			wantSrc:  timesyncv1.TimeSource_TIME_SOURCE_ORPHAN,
			wantRole: timesyncv1.TimeSyncRole_TIME_SYNC_ROLE_CLIENT,
			wantNTPD: true,
		},
		{
			name:     "unsynchronized",
			state:    timesync.State{Applied: time.Now()},
			ctl:      timesync.ControlStatus{Sys: timesync.SysVars{Leap: 3, Stratum: 16}},
			wantSrc:  timesyncv1.TimeSource_TIME_SOURCE_NONE,
			wantRole: timesyncv1.TimeSyncRole_TIME_SYNC_ROLE_CLIENT,
			wantNTPD: true,
		},
		{
			name:     "ntpd not answering is not an error",
			state:    timesync.State{},
			ctlErr:   errors.New("read: connection refused"),
			wantSrc:  timesyncv1.TimeSource_TIME_SOURCE_UNSPECIFIED,
			wantRole: timesyncv1.TimeSyncRole_TIME_SYNC_ROLE_UNSPECIFIED,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := newTimeSyncService(&fakeTimeSyncState{state: tc.state}, tc.ctl, tc.ctlErr)

			resp, err := svc.GetTimeSyncStatus(context.Background(), &timesyncv1.GetTimeSyncStatusRequest{})
			require.NoError(t, err)

			st := resp.GetStatus()
			assert.Equal(t, tc.wantSrc, st.GetSource())
			assert.Equal(t, tc.wantRole, st.GetRole())
			assert.Equal(t, tc.wantSync, st.GetSynchronized())
			assert.Equal(t, tc.wantNTPD, st.GetNtpdReachable())
			assert.Equal(t, tc.state.PPS, st.GetPps())
			assert.Equal(t, tc.state.Broadcasts, st.GetBroadcasting())
		})
	}
}

func TestTimeSyncService_configError(t *testing.T) {
	mgr := &fakeTimeSyncState{state: timesync.State{Applied: time.Now(), Err: "timesync: mesh passphrase is empty"}}
	svc := newTimeSyncService(mgr, meshClientControl(), nil)

	resp, err := svc.GetTimeSyncStatus(context.Background(), &timesyncv1.GetTimeSyncStatusRequest{})
	require.NoError(t, err)
	assert.Equal(t, "timesync: mesh passphrase is empty", resp.GetStatus().GetConfigError())
}
