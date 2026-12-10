package handlers

import (
	"context"
	"time"

	"github.com/rs/zerolog"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	timesyncv1 "github.com/openmanet/openmanetd/internal/api/openmanet/timesync/v1"
	"github.com/openmanet/openmanetd/internal/api/openmanet/timesync/v1/timesyncv1connect"
	"github.com/openmanet/openmanetd/internal/timesync"
)

// TimeSyncStateProvider is the time sync manager's last reconcile outcome.
type TimeSyncStateProvider interface {
	State() timesync.State
}

// TimeSyncService implements timesyncv1connect.TimeSyncServiceHandler.
type TimeSyncService struct {
	Log zerolog.Logger
	// Manager is nil when time sync is disabled.
	Manager TimeSyncStateProvider
	// QueryNTPD overrides the ntpd control query in tests.
	QueryNTPD func(ctx context.Context) (timesync.ControlStatus, error)
}

func (s *TimeSyncService) queryNTPD(ctx context.Context) (timesync.ControlStatus, error) {
	if s.QueryNTPD != nil {
		return s.QueryNTPD(ctx)
	}

	return timesync.QueryControl(ctx, timesync.DefaultControlAddr)
}

// GetTimeSyncStatus returns the manager state and a live view of ntpd. An
// ntpd that does not answer is reported in the response, not as an error.
func (s *TimeSyncService) GetTimeSyncStatus(
	ctx context.Context, _ *timesyncv1.GetTimeSyncStatusRequest,
) (*timesyncv1.GetTimeSyncStatusResponse, error) {
	status := &timesyncv1.TimeSyncStatus{}
	resp := &timesyncv1.GetTimeSyncStatusResponse{Status: status}

	if s.Manager == nil {
		return resp, nil
	}

	st := s.Manager.State()
	status.Enabled = true
	status.Role = timeSyncRole(st)
	status.Pps = st.PPS
	status.Broadcasting = st.Broadcasts
	status.ConfigError = st.Err

	if !st.Applied.IsZero() {
		status.ConfigApplied = timestamppb.New(st.Applied)
	}

	ctl, err := s.queryNTPD(ctx)
	if err != nil {
		s.Log.Debug().Err(err).Msg("ntpd did not answer the status query")

		return resp, nil
	}

	fillNTPDStatus(status, ctl)

	return resp, nil
}

func timeSyncRole(st timesync.State) timesyncv1.TimeSyncRole {
	if st.Applied.IsZero() {
		return timesyncv1.TimeSyncRole_TIME_SYNC_ROLE_UNSPECIFIED
	}

	if st.Role == timesync.RoleGPS {
		return timesyncv1.TimeSyncRole_TIME_SYNC_ROLE_GPS
	}

	return timesyncv1.TimeSyncRole_TIME_SYNC_ROLE_CLIENT
}

func fillNTPDStatus(status *timesyncv1.TimeSyncStatus, ctl timesync.ControlStatus) {
	source, addr := timesync.ClassifySource(ctl)

	status.NtpdReachable = true
	status.Source = timeSource(source)
	status.SourceAddress = addr
	status.Synchronized = source != timesync.SourceNone && source != timesync.SourceOrphan
	status.Stratum = clampUint32(ctl.Sys.Stratum)
	status.Offset = msDuration(ctl.Sys.OffsetMS)
	status.Jitter = msDuration(ctl.Sys.JitterMS)
	status.RootDispersion = msDuration(ctl.Sys.RootDispMS)

	status.Peers = make([]*timesyncv1.TimeSourcePeer, 0, len(ctl.Peers))
	for _, p := range ctl.Peers {
		status.Peers = append(status.Peers, &timesyncv1.TimeSourcePeer{
			Address:       p.SrcAddr,
			ReferenceId:   p.RefID,
			Stratum:       clampUint32(p.Stratum),
			Reach:         uint32(p.Reach),
			Offset:        msDuration(p.OffsetMS),
			Jitter:        msDuration(p.JitterMS),
			Selection:     timeSourceSelection(p.Selection),
			Authenticated: p.Authentic,
		})
	}
}

func timeSource(s timesync.Source) timesyncv1.TimeSource {
	switch s {
	case timesync.SourceNone:
		return timesyncv1.TimeSource_TIME_SOURCE_NONE
	case timesync.SourceGPS:
		return timesyncv1.TimeSource_TIME_SOURCE_GPS
	case timesync.SourcePPS:
		return timesyncv1.TimeSource_TIME_SOURCE_PPS
	case timesync.SourceMesh, timesync.SourceInternet:
		// The proto has no internet source yet; a gateway's upstream server
		// shows as the source address.
		return timesyncv1.TimeSource_TIME_SOURCE_MESH
	case timesync.SourceOrphan:
		return timesyncv1.TimeSource_TIME_SOURCE_ORPHAN
	default:
		return timesyncv1.TimeSource_TIME_SOURCE_UNSPECIFIED
	}
}

// timeSourceSelection maps ntpd's 0-7 selection code onto the enum, which
// reserves 0 for UNSPECIFIED.
func timeSourceSelection(sel timesync.Selection) timesyncv1.TimeSourceSelection {
	if sel < timesync.SelectionReject || sel > timesync.SelectionPPSPeer {
		return timesyncv1.TimeSourceSelection_TIME_SOURCE_SELECTION_UNSPECIFIED
	}

	return timesyncv1.TimeSourceSelection(sel + 1) //nolint:gosec // G115: bounded to 0-7 above
}

func msDuration(ms float64) *durationpb.Duration {
	return durationpb.New(time.Duration(ms * float64(time.Millisecond)))
}

func clampUint32(n int) uint32 {
	if n < 0 {
		return 0
	}

	return uint32(n) //nolint:gosec // G115: ntpd strata are 0-16
}

// Compile-time check that the struct satisfies the generated handler.
var _ timesyncv1connect.TimeSyncServiceHandler = (*TimeSyncService)(nil)
