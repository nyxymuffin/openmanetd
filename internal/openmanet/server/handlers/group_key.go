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
	Generate(ctx context.Context, name string, n int, cipher *macsecgroup.Cipher, enable bool) (macsecgroup.Group, error)
	List(ctx context.Context) ([]macsecgroup.Group, error)
	Export(n int) (macsecgroup.Record, error)
	Apply(ctx context.Context, rec macsecgroup.Record, enable, replace bool) (macsecgroup.Group, error)
	SetEnabled(ctx context.Context, n int, enabled bool) (macsecgroup.Group, error)
	Delete(ctx context.Context, n int) error
}

// GroupKeyService implements groupkeyv1connect.GroupKeyServiceHandler.
// Only ExportGroupKey returns key material, and nothing here logs it:
// log lines carry the group number and name only.
type GroupKeyService struct {
	Log zerolog.Logger
	// Manager nil makes every RPC CodeFailedPrecondition.
	Manager GroupKeyManager
	// Hostname can be overridden for tests; nil falls back to os.Hostname.
	Hostname func() (string, error)
}

var errGroupKeysUnavailable = errors.New("group keying is not available on this node")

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

	n := int(req.GetGroupNumber())

	g, err := s.Manager.Generate(ctx, req.GetName(), n, cipher, req.GetEnable())
	if err != nil {
		return nil, s.mapError("generate", n, err)
	}

	s.Log.Info().Int("group", n).Str("name", g.Name).Msg("Generated group key")

	return &groupkeyv1.GenerateGroupKeyResponse{Group: groupToProto(g)}, nil
}

// ListGroupKeys returns every stored group with live status.
func (s *GroupKeyService) ListGroupKeys(ctx context.Context, _ *emptypb.Empty) (*groupkeyv1.ListGroupKeysResponse, error) {
	if s.Manager == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errGroupKeysUnavailable)
	}

	groups, err := s.Manager.List(ctx)
	if err != nil {
		return nil, s.mapError("list", 0, err)
	}

	res := &groupkeyv1.ListGroupKeysResponse{Groups: make([]*groupkeyv1.GroupKey, 0, len(groups))}
	for _, g := range groups {
		res.Groups = append(res.Groups, groupToProto(g))
	}

	return res, nil
}

// ExportGroupKey renders one group as a QR code and text.
func (s *GroupKeyService) ExportGroupKey(_ context.Context, req *groupkeyv1.ExportGroupKeyRequest) (*groupkeyv1.ExportGroupKeyResponse, error) {
	if s.Manager == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errGroupKeysUnavailable)
	}

	n := int(req.GetGroupNumber())

	rec, err := s.Manager.Export(n)
	if err != nil {
		return nil, s.mapError("export", n, err)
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
			GroupNumber: uint32(rec.GroupNumber), //nolint:gosec // 1-8, checked by the store
			Ckn:         rec.CKN,
			Cak:         rec.CAK,
			CipherSuite: cipherToProto(rec.Cipher),
			CreatedAt:   timestamppb.New(rec.CreatedAt),
		},
	}

	text, err := groupkey.Encode(payload)
	if err != nil {
		s.Log.Error().Err(err).Int("group", n).Msg("Failed to encode group key")

		return nil, connect.NewError(connect.CodeInternal, err)
	}

	svg, err := groupkey.RenderSVG(text)
	if err != nil {
		s.Log.Error().Err(err).Int("group", n).Msg("Failed to render group key QR")

		return nil, connect.NewError(connect.CodeInternal, err)
	}

	s.Log.Info().Int("group", n).Msg("Exported group key")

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
		Name:        m.GetName(),
		GroupNumber: int(m.GetGroupNumber()),
		CKN:         m.GetCkn(),
		CAK:         m.GetCak(),
		Cipher:      cipherFromProto(m.GetCipherSuite()),
		CreatedAt:   m.GetCreatedAt().AsTime(),
	}

	g, err := s.Manager.Apply(ctx, rec, req.GetEnable(), req.GetReplaceExisting())
	if err != nil {
		return nil, s.mapError("apply", rec.GroupNumber, err)
	}

	s.Log.Info().Int("group", rec.GroupNumber).Str("name", g.Name).
		Str("source", req.GetPayload().GetSourceHostname()).Msg("Applied group key")

	return &groupkeyv1.ApplyGroupKeyResponse{Group: groupToProto(g)}, nil
}

// SetGroupKeyEnabled starts or stops a group.
func (s *GroupKeyService) SetGroupKeyEnabled(ctx context.Context, req *groupkeyv1.SetGroupKeyEnabledRequest) (*groupkeyv1.SetGroupKeyEnabledResponse, error) {
	if s.Manager == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errGroupKeysUnavailable)
	}

	n := int(req.GetGroupNumber())

	g, err := s.Manager.SetEnabled(ctx, n, req.GetEnabled())
	if err != nil {
		return nil, s.mapError("set enabled", n, err)
	}

	s.Log.Info().Int("group", n).Bool("enabled", req.GetEnabled()).Msg("Changed group state")

	return &groupkeyv1.SetGroupKeyEnabledResponse{Group: groupToProto(g)}, nil
}

// DeleteGroupKey stops a group and erases its key.
func (s *GroupKeyService) DeleteGroupKey(ctx context.Context, req *groupkeyv1.DeleteGroupKeyRequest) (*groupkeyv1.DeleteGroupKeyResponse, error) {
	if s.Manager == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errGroupKeysUnavailable)
	}

	n := int(req.GetGroupNumber())
	if err := s.Manager.Delete(ctx, n); err != nil {
		return nil, s.mapError("delete", n, err)
	}

	s.Log.Info().Int("group", n).Msg("Deleted group key")

	return &groupkeyv1.DeleteGroupKeyResponse{}, nil
}

// mapError turns manager errors into connect codes. None of the
// manager's errors carry key bytes.
func (s *GroupKeyService) mapError(op string, n int, err error) error {
	var conflict *macsecgroup.ConflictError

	switch {
	case errors.Is(err, macsecgroup.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("group %d is not stored", n))
	case errors.Is(err, macsecgroup.ErrGroupInUse), errors.Is(err, macsecgroup.ErrCKNElsewhere):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, macsecgroup.ErrKeyMismatch), errors.Is(err, macsecgroup.ErrInvalid):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.As(err, &conflict):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	}

	s.Log.Error().Err(err).Str("op", op).Int("group", n).Msg("Group key operation failed")

	return connect.NewError(connect.CodeInternal, fmt.Errorf("%s group %d: %w", op, n, err))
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
		GroupNumber:    uint32(g.GroupNumber), //nolint:gosec // 1-8, checked by the store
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
