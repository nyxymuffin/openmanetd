//go:build integration

package handlers_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"connectrpc.com/validate"
	groupkeyv1 "github.com/openmanet/openmanetd/internal/api/openmanet/group_key/v1"
	groupkeyconnect "github.com/openmanet/openmanetd/internal/api/openmanet/group_key/v1/group_keyv1connect"
	"github.com/openmanet/openmanetd/internal/openmanet/server/handlers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"
)

func newGroupKeyTestServer(t *testing.T, mgr handlers.GroupKeyManager) groupkeyconnect.GroupKeyServiceClient {
	t.Helper()

	mux := http.NewServeMux()
	mux.Handle(groupkeyconnect.NewGroupKeyServiceHandler(&handlers.GroupKeyService{
		Log:      zerolog.Nop(),
		Manager:  mgr,
		Hostname: func() (string, error) { return "alpha", nil },
	}, connect.WithInterceptors(validate.NewInterceptor())))

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return groupkeyconnect.NewGroupKeyServiceClient(http.DefaultClient, srv.URL, connect.WithGRPCWeb())
}

func TestIntegration_ApplyGroupKey_validation(t *testing.T) {
	mgr := &fakeGroupKeyManager{}
	client := newGroupKeyTestServer(t, mgr)

	material := func(cakLen int) *groupkeyv1.GroupKeyMaterial {
		return &groupkeyv1.GroupKeyMaterial{
			Name: "Blue", GroupNumber: 1,
			Ckn: groupKeyBytes(t, 16), Cak: groupKeyBytes(t, cakLen),
			CipherSuite: groupkeyv1.MacsecCipherSuite_MACSEC_CIPHER_SUITE_GCM_AES_128,
		}
	}

	_, err := client.ApplyGroupKey(context.Background(), &groupkeyv1.ApplyGroupKeyRequest{
		Payload: &groupkeyv1.GroupKeyPayload{Group: material(31)},
	})
	requireCode(t, err, connect.CodeInvalidArgument)
	assert.Empty(t, mgr.calls, "an invalid payload never reaches the manager")

	_, err = client.ApplyGroupKey(context.Background(), &groupkeyv1.ApplyGroupKeyRequest{
		Payload: &groupkeyv1.GroupKeyPayload{Group: material(32)},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"apply"}, mgr.calls)
}

func TestIntegration_GroupKey_rangeChecks(t *testing.T) {
	client := newGroupKeyTestServer(t, &fakeGroupKeyManager{})

	for _, n := range []uint32{0, 9} {
		_, err := client.ExportGroupKey(context.Background(), &groupkeyv1.ExportGroupKeyRequest{GroupNumber: n})
		requireCode(t, err, connect.CodeInvalidArgument)
	}

	_, err := client.GenerateGroupKey(context.Background(), &groupkeyv1.GenerateGroupKeyRequest{Name: "", GroupNumber: 1})
	requireCode(t, err, connect.CodeInvalidArgument)

	_, err = client.ListGroupKeys(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)
}
