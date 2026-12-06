package handlers_test

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	groupkeyv1 "github.com/openmanet/openmanetd/internal/api/openmanet/group_key/v1"
	"github.com/openmanet/openmanetd/internal/groupkey"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/openmanet/openmanetd/internal/openmanet/server/handlers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func groupKeyBytes(t *testing.T, n int) []byte {
	t.Helper()

	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)

	return b
}

func newGroupKeyService(mgr handlers.GroupKeyManager) *handlers.GroupKeyService {
	return &handlers.GroupKeyService{
		Log:      zerolog.Nop(),
		Manager:  mgr,
		Hostname: func() (string, error) { return "alpha", nil },
	}
}

func requireCode(t *testing.T, err error, code connect.Code) {
	t.Helper()

	var connectErr *connect.Error
	require.ErrorAs(t, err, &connectErr)
	assert.Equal(t, code, connectErr.Code())
}

func TestGroupKeyService_nilManager(t *testing.T) {
	svc := newGroupKeyService(nil)
	ctx := context.Background()

	_, err := svc.GetGroupKey(ctx, &emptypb.Empty{})
	requireCode(t, err, connect.CodeFailedPrecondition)

	_, err = svc.ExportGroupKey(ctx, &emptypb.Empty{})
	requireCode(t, err, connect.CodeFailedPrecondition)
}

func TestGroupKeyService_generate(t *testing.T) {
	mgr := &fakeGroupKeyManager{}
	svc := newGroupKeyService(mgr)

	res, err := svc.GenerateGroupKey(context.Background(), &groupkeyv1.GenerateGroupKeyRequest{
		Name: "CT", Enable: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "37D9", res.GetGroup().GetGroupId())
	assert.Nil(t, mgr.genCipher, "UNSPECIFIED leaves the node default")
	assert.False(t, mgr.genReplace)

	_, err = svc.GenerateGroupKey(context.Background(), &groupkeyv1.GenerateGroupKeyRequest{
		Name: "Red", CipherSuite: groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_256, ReplaceExisting: true,
	})
	require.NoError(t, err)
	require.NotNil(t, mgr.genCipher)
	assert.Equal(t, macsecgroup.CipherGCMAES256, *mgr.genCipher)
	assert.True(t, mgr.genReplace)
}

func TestGroupKeyService_getHasNoSecret(t *testing.T) {
	mgr := &fakeGroupKeyManager{group: &macsecgroup.Group{
		Name: "CT", ID: "37D9", VLAN: 3566, Subnet: "10.102.0.0/16",
		CKN: groupKeyBytes(t, 16), Fingerprint: "0123abcd",
		Enabled: true, CreatedAt: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
		Status: macsecgroup.Status{
			State: macsecgroup.StateSecured, PeerCount: 2, KeyServerMAC: "02:00:00:00:00:01",
			Interface: "macsec-grp", Bridge: "br-grp",
		},
	}}

	res, err := newGroupKeyService(mgr).GetGroupKey(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)

	g := res.GetGroup()
	require.NotNil(t, g)
	assert.Equal(t, "37D9", g.GetGroupId())
	assert.Equal(t, uint32(3566), g.GetVlanId())
	assert.Equal(t, "10.102.0.0/16", g.GetSubnet())
	assert.Equal(t, "0123abcd", g.GetKeyFingerprint())
	assert.Equal(t, groupkeyv1.GroupKeyState_GROUP_KEY_STATE_SECURED, g.GetStatus().GetState())
	assert.Equal(t, uint32(2), g.GetStatus().GetPeerCount())
	assert.Equal(t, "br-grp", g.GetStatus().GetBridgeName())
}

func TestGroupKeyService_getNoGroup(t *testing.T) {
	res, err := newGroupKeyService(&fakeGroupKeyManager{}).GetGroupKey(context.Background(), &emptypb.Empty{})
	require.NoError(t, err, "no group is a normal state, not an error")
	assert.Nil(t, res.GetGroup())
}

func TestGroupKeyService_exportRoundTrips(t *testing.T) {
	rec := macsecgroup.Record{
		Name: "CT", CKN: groupKeyBytes(t, 16), CAK: groupKeyBytes(t, 32),
		Cipher: macsecgroup.CipherGCMAES256, CreatedAt: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
	}

	res, err := newGroupKeyService(&fakeGroupKeyManager{record: rec}).
		ExportGroupKey(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)

	assert.Contains(t, res.GetSvg(), `aria-label="Group key QR code"`)
	assert.Contains(t, res.GetPayloadText(), "OPENMANETGK2:")

	decoded, err := groupkey.Decode(res.GetPayloadText())
	require.NoError(t, err)
	assert.Equal(t, "alpha", decoded.GetSourceHostname())
	assert.Equal(t, "CT", decoded.GetGroup().GetName())
	assert.Equal(t, rec.CAK, decoded.GetGroup().GetCak())
	assert.Equal(t, groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_256, decoded.GetGroup().GetCipherSuite())
}

func TestGroupKeyService_applyPassesFlags(t *testing.T) {
	mgr := &fakeGroupKeyManager{}
	cak := groupKeyBytes(t, 32)

	_, err := newGroupKeyService(mgr).ApplyGroupKey(context.Background(), &groupkeyv1.ApplyGroupKeyRequest{
		Payload: &groupkeyv1.GroupKeyPayload{
			SourceHostname: "bravo",
			Group: &groupkeyv1.GroupKeyMaterial{
				Name: "CT", Ckn: groupKeyBytes(t, 16), Cak: cak,
				CipherSuite: groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_128,
				CreatedAt:   timestamppb.Now(),
			},
		},
		Enable:          true,
		ReplaceExisting: true,
	})
	require.NoError(t, err)

	assert.Equal(t, "CT", mgr.applied.Name)
	assert.Equal(t, cak, mgr.applied.CAK)
	assert.True(t, mgr.applyEnable)
	assert.True(t, mgr.applyRepl)
}

func TestGroupKeyService_errorCodes(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code connect.Code
	}{
		{"not found", macsecgroup.ErrNotFound, connect.CodeNotFound},
		{"key mismatch", macsecgroup.ErrKeyMismatch, connect.CodeInvalidArgument},
		{"invalid", macsecgroup.ErrInvalid, connect.CodeInvalidArgument},
		{"conflict", &macsecgroup.ConflictError{Name: "CT", Fingerprint: "0123abcd"}, connect.CodeFailedPrecondition},
		{"other", errors.New("uci commit failed"), connect.CodeInternal},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := newGroupKeyService(&fakeGroupKeyManager{err: tc.err})

			_, err := svc.SetGroupKeyEnabled(context.Background(), &groupkeyv1.SetGroupKeyEnabledRequest{Enabled: true})
			requireCode(t, err, tc.code)

			_, err = svc.DeleteGroupKey(context.Background(), &emptypb.Empty{})
			requireCode(t, err, tc.code)
		})
	}
}

func TestGroupKeyService_conflictMessageNamesGroup(t *testing.T) {
	svc := newGroupKeyService(&fakeGroupKeyManager{err: &macsecgroup.ConflictError{Name: "CT", Fingerprint: "0123abcd"}})

	_, err := svc.GenerateGroupKey(context.Background(), &groupkeyv1.GenerateGroupKeyRequest{Name: "TA"})

	var connectErr *connect.Error
	require.ErrorAs(t, err, &connectErr)
	assert.Contains(t, connectErr.Message(), `"CT"`)
	assert.Contains(t, connectErr.Message(), "0123abcd")
}
