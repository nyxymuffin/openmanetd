package handlers

import (
	"context"
	"errors"
	"fmt"
	"os"

	"connectrpc.com/connect"
	groupkeyv1 "github.com/openmanet/openmanetd/internal/api/openmanet/group_key/v1"
	"github.com/openmanet/openmanetd/internal/groupkey"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/rs/zerolog"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// GroupKeyManager is what GroupKeyService needs from macsecgroup.Manager.
type GroupKeyManager interface {
	Generate(ctx context.Context, name string, cipher *macsecgroup.Cipher, enable, replace bool) (macsecgroup.Group, error)
	Get(ctx context.Context) (macsecgroup.Group, error)
	Export() (macsecgroup.Record, error)
	Apply(ctx context.Context, rec macsecgroup.Record, enable, replace bool) (macsecgroup.Group, error)
	SetEnabled(ctx context.Context, enabled bool) (macsecgroup.Group, error)
	Delete(ctx context.Context) error
}

// GroupKeyService implements groupkeyv1connect.GroupKeyServiceHandler.
// Only ExportGroupKey returns key material, and nothing here logs it:
// log lines carry the group name and ID only.
type GroupKeyService struct {
	Log zerolog.Logger
	// Manager nil makes every RPC CodeFailedPrecondition.
	Manager GroupKeyManager
	// Hostname can be overridden for tests; nil falls back to os.Hostname.
	Hostname func() (string, error)
}

var (
	errGroupKeysUnavailable = errors.New("group keying is not available on this node")
	errNoGroup              = errors.New("this node is not in a group")
)

func (s *GroupKeyService) hostname() (string, error) {
	if s.Hostname != nil {
		return s.Hostname()
	}

	name, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("read hostname: %w", err)
	}

	return name, nil
}

// GenerateGroupKey creates a new group from the kernel RNG.
func (s *GroupKeyService) GenerateGroupKey(ctx context.Context, req *groupkeyv1.GenerateGroupKeyRequest) (*groupkeyv1.GenerateGroupKeyResponse, error) {
	if s.Manager == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errGroupKeysUnavailable)
	}

	var cipher *macsecgroup.Cipher

	if req.GetCipherSuite() != groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_UNSPECIFIED {
		c := cipherFromProto(req.GetCipherSuite())
		cipher = &c
	}

	g, err := s.Manager.Generate(ctx, req.GetName(), cipher, req.GetEnable(), req.GetReplaceExisting())
	if err != nil {
		return nil, s.mapError("generate", err)
	}

	s.Log.Info().Str("name", g.Name).Str("group_id", g.ID).Msg("Generated group key")

	return &groupkeyv1.GenerateGroupKeyResponse{Group: groupToProto(g)}, nil
}

// GetGroupKey returns the stored group with live status. No group is not
// an error: the response's group is unset.
func (s *GroupKeyService) GetGroupKey(ctx context.Context, _ *emptypb.Empty) (*groupkeyv1.GetGroupKeyResponse, error) {
	if s.Manager == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errGroupKeysUnavailable)
	}

	g, err := s.Manager.Get(ctx)
	if errors.Is(err, macsecgroup.ErrNotFound) {
		return &groupkeyv1.GetGroupKeyResponse{}, nil
	}

	if err != nil {
		return nil, s.mapError("get", err)
	}

	return &groupkeyv1.GetGroupKeyResponse{Group: groupToProto(g)}, nil
}

// ExportGroupKey renders the stored group as a QR code and text.
func (s *GroupKeyService) ExportGroupKey(_ context.Context, _ *emptypb.Empty) (*groupkeyv1.ExportGroupKeyResponse, error) {
	if s.Manager == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errGroupKeysUnavailable)
	}

	rec, err := s.Manager.Export()
	if err != nil {
		return nil, s.mapError("export", err)
	}

	hostname, err := s.hostname()
	if err != nil {
		s.Log.Error().Err(err).Msg("Failed to read hostname")

		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("read hostname: %w", err))
	}

	if len(hostname) > maxSourceHostname {
		hostname = hostname[:maxSourceHostname]
	}

	payload := &groupkeyv1.GroupKeyPayload{
		SourceHostname: hostname,
		Group: &groupkeyv1.GroupKeyMaterial{
			Name:        rec.Name,
			Ckn:         rec.CKN,
			Cak:         rec.CAK,
			CipherSuite: cipherToProto(rec.Cipher),
			CreatedAt:   timestamppb.New(rec.CreatedAt),
		},
	}

	id := rec.Identity().ID

	text, err := groupkey.Encode(payload)
	if err != nil {
		s.Log.Error().Err(err).Str("group_id", id).Msg("Failed to encode group key")

		return nil, connect.NewError(connect.CodeInternal, err)
	}

	svg, err := groupkey.RenderSVG(text)
	if err != nil {
		s.Log.Error().Err(err).Str("group_id", id).Msg("Failed to render group key QR")

		return nil, connect.NewError(connect.CodeInternal, err)
	}

	s.Log.Info().Str("group_id", id).Msg("Exported group key")

	return &groupkeyv1.ExportGroupKeyResponse{Payload: payload, PayloadText: text, Svg: svg}, nil
}

// ApplyGroupKey stores the group in a scanned payload. The validate
// interceptor has already checked the payload against the proto rules.
func (s *GroupKeyService) ApplyGroupKey(ctx context.Context, req *groupkeyv1.ApplyGroupKeyRequest) (*groupkeyv1.ApplyGroupKeyResponse, error) {
	if s.Manager == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errGroupKeysUnavailable)
	}

	m := req.GetPayload().GetGroup()
	rec := macsecgroup.Record{
		Name:      m.GetName(),
		CKN:       m.GetCkn(),
		CAK:       m.GetCak(),
		Cipher:    cipherFromProto(m.GetCipherSuite()),
		CreatedAt: m.GetCreatedAt().AsTime(),
	}

	g, err := s.Manager.Apply(ctx, rec, req.GetEnable(), req.GetReplaceExisting())
	if err != nil {
		return nil, s.mapError("apply", err)
	}

	s.Log.Info().Str("name", g.Name).Str("group_id", g.ID).
		Str("source", req.GetPayload().GetSourceHostname()).Msg("Applied group key")

	return &groupkeyv1.ApplyGroupKeyResponse{Group: groupToProto(g)}, nil
}

// SetGroupKeyEnabled starts or stops the group.
func (s *GroupKeyService) SetGroupKeyEnabled(ctx context.Context, req *groupkeyv1.SetGroupKeyEnabledRequest) (*groupkeyv1.SetGroupKeyEnabledResponse, error) {
	if s.Manager == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errGroupKeysUnavailable)
	}

	g, err := s.Manager.SetEnabled(ctx, req.GetEnabled())
	if err != nil {
		return nil, s.mapError("set enabled", err)
	}

	s.Log.Info().Str("group_id", g.ID).Bool("enabled", req.GetEnabled()).Msg("Changed group state")

	return &groupkeyv1.SetGroupKeyEnabledResponse{Group: groupToProto(g)}, nil
}

// DeleteGroupKey stops the group and erases its key.
func (s *GroupKeyService) DeleteGroupKey(ctx context.Context, _ *emptypb.Empty) (*groupkeyv1.DeleteGroupKeyResponse, error) {
	if s.Manager == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errGroupKeysUnavailable)
	}

	if err := s.Manager.Delete(ctx); err != nil {
		return nil, s.mapError("delete", err)
	}

	s.Log.Info().Msg("Deleted group key")

	return &groupkeyv1.DeleteGroupKeyResponse{}, nil
}

// mapError turns manager errors into connect codes. None of the
// manager's errors carry key bytes.
func (s *GroupKeyService) mapError(op string, err error) error {
	var conflict *macsecgroup.ConflictError

	switch {
	case errors.Is(err, macsecgroup.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, errNoGroup)
	case errors.Is(err, macsecgroup.ErrKeyMismatch), errors.Is(err, macsecgroup.ErrInvalid):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.As(err, &conflict):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	}

	s.Log.Error().Err(err).Str("op", op).Msg("Group key operation failed")

	return connect.NewError(connect.CodeInternal, fmt.Errorf("%s group: %w", op, err))
}

func cipherFromProto(c groupkeyv1.MacsecCipherSuite) macsecgroup.Cipher {
	if c == groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_256 {
		return macsecgroup.CipherGCMAES256
	}

	return macsecgroup.CipherGCMAES128
}

func cipherToProto(c macsecgroup.Cipher) groupkeyv1.MacsecCipherSuite {
	if c == macsecgroup.CipherGCMAES256 {
		return groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_256
	}

	return groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_128
}

func stateToProto(s macsecgroup.State) groupkeyv1.GroupKeyState {
	switch s {
	case macsecgroup.StateDisabled:
		return groupkeyv1.GroupKeyState_GROUP_KEY_STATE_DISABLED
	case macsecgroup.StateStarting:
		return groupkeyv1.GroupKeyState_GROUP_KEY_STATE_STARTING
	case macsecgroup.StateNoPeers:
		return groupkeyv1.GroupKeyState_GROUP_KEY_STATE_NO_PEERS
	case macsecgroup.StateSecured:
		return groupkeyv1.GroupKeyState_GROUP_KEY_STATE_SECURED
	case macsecgroup.StateFailed:
		return groupkeyv1.GroupKeyState_GROUP_KEY_STATE_FAILED
	}

	return groupkeyv1.GroupKeyState_GROUP_KEY_STATE_UNSPECIFIED
}

func groupToProto(g macsecgroup.Group) *groupkeyv1.GroupKey {
	return &groupkeyv1.GroupKey{
		Name:           g.Name,
		GroupId:        g.ID,
		VlanId:         uint32(g.VLAN), //nolint:gosec // 1024-4093, from DeriveIdentity
		Subnet:         g.Subnet,
		Ckn:            g.CKN,
		KeyFingerprint: g.Fingerprint,
		CipherSuite:    cipherToProto(g.Cipher),
		CreatedAt:      timestamppb.New(g.CreatedAt),
		Enabled:        g.Enabled,
		Status: &groupkeyv1.GroupKeyStatus{
			State:         stateToProto(g.Status.State),
			PeerCount:     uint32(g.Status.PeerCount), //nolint:gosec // a peer count is never negative
			IsKeyServer:   g.Status.IsKeyServer,
			KeyServerMac:  g.Status.KeyServerMAC,
			InterfaceName: g.Status.Interface,
			BridgeName:    g.Status.Bridge,
			Detail:        g.Status.Detail,
		},
	}
}
