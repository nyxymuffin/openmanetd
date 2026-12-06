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

	_, err := svc.ListGroupKeys(ctx, &emptypb.Empty{})
	requireCode(t, err, connect.CodeFailedPrecondition)

	_, err = svc.ExportGroupKey(ctx, &groupkeyv1.ExportGroupKeyRequest{GroupNumber: 1})
	requireCode(t, err, connect.CodeFailedPrecondition)
}

func TestGroupKeyService_generateCipher(t *testing.T) {
	mgr := &fakeGroupKeyManager{}
	svc := newGroupKeyService(mgr)

	res, err := svc.GenerateGroupKey(context.Background(), &groupkeyv1.GenerateGroupKeyRequest{
		Name: "Blue", GroupNumber: 2, Enable: true,
	})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), res.GetGroup().GetGroupNumber())
	assert.Nil(t, mgr.genCipher, "UNSPECIFIED leaves the node default")

	_, err = svc.GenerateGroupKey(context.Background(), &groupkeyv1.GenerateGroupKeyRequest{
		Name: "Red", GroupNumber: 3, CipherSuite: groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_256,
	})
	require.NoError(t, err)
	require.NotNil(t, mgr.genCipher)
	assert.Equal(t, macsecgroup.CipherGCMAES256, *mgr.genCipher)
}

func TestGroupKeyService_listHasNoSecret(t *testing.T) {
	mgr := &fakeGroupKeyManager{groups: []macsecgroup.Group{{
		Name: "Blue", GroupNumber: 1, CKN: groupKeyBytes(t, 16), Fingerprint: "0123abcd",
		Enabled: true, CreatedAt: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
		Status: macsecgroup.Status{
			State: macsecgroup.StateSecured, PeerCount: 2, KeyServerMAC: "02:00:00:00:00:01",
			Interface: "macsec-grp1", Bridge: "br-grp1",
		},
	}}}

	res, err := newGroupKeyService(mgr).ListGroupKeys(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)
	require.Len(t, res.GetGroups(), 1)

	g := res.GetGroups()[0]
	assert.Equal(t, "0123abcd", g.GetKeyFingerprint())
	assert.Equal(t, groupkeyv1.GroupKeyState_GROUP_KEY_STATE_SECURED, g.GetStatus().GetState())
	assert.Equal(t, uint32(2), g.GetStatus().GetPeerCount())
	assert.Equal(t, "br-grp1", g.GetStatus().GetBridgeName())
}

func TestGroupKeyService_exportRoundTrips(t *testing.T) {
	rec := macsecgroup.Record{
		Name: "Blue", GroupNumber: 4, CKN: groupKeyBytes(t, 16), CAK: groupKeyBytes(t, 32),
		Cipher: macsecgroup.CipherGCMAES256, CreatedAt: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
	}

	res, err := newGroupKeyService(&fakeGroupKeyManager{record: rec}).
		ExportGroupKey(context.Background(), &groupkeyv1.ExportGroupKeyRequest{GroupNumber: 4})
	require.NoError(t, err)

	assert.Contains(t, res.GetSvg(), `aria-label="Group key QR code"`)

	decoded, err := groupkey.Decode(res.GetPayloadText())
	require.NoError(t, err)
	assert.Equal(t, "alpha", decoded.GetSourceHostname())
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
				Name: "Blue", GroupNumber: 5, Ckn: groupKeyBytes(t, 16), Cak: cak,
				CipherSuite: groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_128,
				CreatedAt:   timestamppb.Now(),
			},
		},
		Enable:          true,
		ReplaceExisting: true,
	})
	require.NoError(t, err)

	assert.Equal(t, 5, mgr.applied.GroupNumber)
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
		{"in use", macsecgroup.ErrGroupInUse, connect.CodeAlreadyExists},
		{"CKN elsewhere", macsecgroup.ErrCKNElsewhere, connect.CodeAlreadyExists},
		{"key mismatch", macsecgroup.ErrKeyMismatch, connect.CodeInvalidArgument},
		{"invalid", macsecgroup.ErrInvalid, connect.CodeInvalidArgument},
		{"conflict", &macsecgroup.ConflictError{GroupNumber: 1, Name: "Blue", Fingerprint: "0123abcd"}, connect.CodeFailedPrecondition},
		{"other", errors.New("uci commit failed"), connect.CodeInternal},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := newGroupKeyService(&fakeGroupKeyManager{err: tc.err})

			_, err := svc.SetGroupKeyEnabled(context.Background(), &groupkeyv1.SetGroupKeyEnabledRequest{GroupNumber: 1, Enabled: true})
			requireCode(t, err, tc.code)

			_, err = svc.DeleteGroupKey(context.Background(), &groupkeyv1.DeleteGroupKeyRequest{GroupNumber: 1})
			requireCode(t, err, tc.code)
		})
	}
}
