package handlers_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	commsv1 "github.com/openmanet/openmanetd/internal/api/openmanet/comms/v1"
	"github.com/openmanet/openmanetd/internal/openmanet/server/handlers"
)

func newP25Service(t *testing.T, enabled bool) (*handlers.CommsService, *fakeCommsManager, string) {
	t.Helper()

	dir := t.TempDir()
	yml := "comms:\n  enable: " + map[bool]string{true: "true", false: "false"}[enabled] +
		"\n  encryption:\n    keyFile: " + filepath.Join(dir, "keys") +
		"\n  fne:\n    secretFile: " + filepath.Join(dir, "fne") + "\n"
	mgr := &fakeCommsManager{running: enabled}

	return &handlers.CommsService{Cfg: setupCommsTestConfig(t, yml), Log: zerolog.Nop(), CommsManager: mgr}, mgr, dir
}

func gatewayFNE() *commsv1.FNEConfig {
	return &commsv1.FNEConfig{
		Enable: true, Address: "fne.example:62031", PeerId: 9000, Identity: "GW",
		TalkGroups: map[uint32]uint32{1: 31337},
	}
}

func requireCode(t *testing.T, err error, code connect.Code) {
	t.Helper()

	var ce *connect.Error
	require.ErrorAs(t, err, &ce)
	assert.Equal(t, code, ce.Code())
}

func TestUpdateP25Config_gateway(t *testing.T) {
	svc, mgr, dir := newP25Service(t, true)
	ctx := context.Background()
	psk := bytes.Repeat([]byte{7}, 32)

	resp, err := svc.UpdateP25Config(ctx, &commsv1.UpdateP25ConfigRequest{
		RadioId: proto.Uint32(1000), Fne: gatewayFNE(),
		FnePassword: proto.String("hunter2"), FnePresharedKey: psk,
	})
	require.NoError(t, err)

	got := resp.GetConfig()
	assert.Equal(t, uint32(1000), got.GetRadioId())
	assert.Equal(t, map[uint32]uint32{1: 31337}, got.GetFne().GetTalkGroups())
	assert.True(t, got.GetFne().GetPasswordSet())
	assert.True(t, got.GetFne().GetPresharedKeySet())
	assert.Equal(t, 1, mgr.getEnableCalls(), "comms restarted")

	raw, err := os.ReadFile(filepath.Join(dir, "fne"))
	require.NoError(t, err)
	assert.Contains(t, string(raw), "password hunter2\n")

	wire, err := proto.Marshal(resp)
	require.NoError(t, err)
	assert.NotContains(t, string(wire), "hunter2", "secrets are write-only")
	assert.False(t, bytes.Contains(wire, psk))

	// A radio ID change alone keeps the FNE settings and secrets.
	resp, err = svc.UpdateP25Config(ctx, &commsv1.UpdateP25ConfigRequest{RadioId: proto.Uint32(1001)})
	require.NoError(t, err)
	assert.Equal(t, "fne.example:62031", resp.GetConfig().GetFne().GetAddress())
	assert.True(t, resp.GetConfig().GetFne().GetPasswordSet())

	// Clearing the key leaves the password.
	resp, err = svc.UpdateP25Config(ctx, &commsv1.UpdateP25ConfigRequest{FnePresharedKey: []byte{}})
	require.NoError(t, err)
	assert.False(t, resp.GetConfig().GetFne().GetPresharedKeySet())
	assert.True(t, resp.GetConfig().GetFne().GetPasswordSet())
}

func TestUpdateP25Config_rejects(t *testing.T) {
	ctx := context.Background()

	for name, req := range map[string]*commsv1.UpdateP25ConfigRequest{
		"gateway without radio ID": {Fne: gatewayFNE(), FnePassword: proto.String("pw")},
		"gateway without password": {RadioId: proto.Uint32(1), Fne: gatewayFNE()},
		"bad address": {RadioId: proto.Uint32(1), FnePassword: proto.String("pw"), Fne: &commsv1.FNEConfig{
			Enable: true, Address: "nope", PeerId: 1, TalkGroups: map[uint32]uint32{1: 2},
		}},
		"password with newline": {FnePassword: proto.String("a\npresharedKey 00")},
	} {
		svc, mgr, _ := newP25Service(t, true)
		_, err := svc.UpdateP25Config(ctx, req)
		requireCode(t, err, connect.CodeInvalidArgument)
		assert.Zero(t, mgr.getEnableCalls(), name)
	}
}

func TestUpdateP25Config_restartFailure(t *testing.T) {
	svc, mgr, _ := newP25Service(t, true)
	mgr.enableErr = errors.New("boom")

	_, err := svc.UpdateP25Config(context.Background(), &commsv1.UpdateP25ConfigRequest{RadioId: proto.Uint32(5)})
	requireCode(t, err, connect.CodeFailedPrecondition)

	got, err := svc.GetP25Config(context.Background(), &commsv1.GetP25ConfigRequest{})
	require.NoError(t, err)
	assert.Equal(t, uint32(5), got.GetConfig().GetRadioId(), "the setting is saved anyway")
}

func TestImportKeyContainer(t *testing.T) {
	vector, err := os.ReadFile("../../../comms/ekc/testdata/kfdtool.ekc")
	require.NoError(t, err)

	ctx := context.Background()

	t.Run("wrong password", func(t *testing.T) {
		svc, mgr, dir := newP25Service(t, true)
		_, err := svc.ImportKeyContainer(ctx, &commsv1.ImportKeyContainerRequest{Container: vector, Password: "nope"})
		requireCode(t, err, connect.CodeInvalidArgument)
		assert.NoFileExists(t, filepath.Join(dir, "keys"))
		assert.Zero(t, mgr.getEnableCalls())
	})

	t.Run("imports", func(t *testing.T) {
		svc, mgr, dir := newP25Service(t, true)
		resp, err := svc.ImportKeyContainer(ctx, &commsv1.ImportKeyContainerRequest{Container: vector, Password: "correct horse battery"})
		require.NoError(t, err)
		assert.Equal(t, []uint32{0x50, 0x1234}, resp.GetKeyIds())
		assert.Equal(t, uint32(2), resp.GetSkipped())
		assert.FileExists(t, filepath.Join(dir, "keys"))
		assert.Equal(t, 1, mgr.getEnableCalls())

		got, err := svc.GetP25Config(ctx, &commsv1.GetP25ConfigRequest{})
		require.NoError(t, err)
		assert.True(t, got.GetConfig().GetKeyFilePresent())
	})

	t.Run("comms off is not restarted", func(t *testing.T) {
		svc, mgr, _ := newP25Service(t, false)
		_, err := svc.ImportKeyContainer(ctx, &commsv1.ImportKeyContainerRequest{Container: vector, Password: "correct horse battery"})
		require.NoError(t, err)
		assert.Zero(t, mgr.getEnableCalls())
	})

	t.Run("garbage", func(t *testing.T) {
		svc, _, _ := newP25Service(t, true)
		_, err := svc.ImportKeyContainer(ctx, &commsv1.ImportKeyContainerRequest{Container: []byte(strings.Repeat("x", 64)), Password: "pw"})
		requireCode(t, err, connect.CodeInvalidArgument)
	})
}

func TestUpdateP25Config_encryptedTalkGroups(t *testing.T) {
	svc, mgr, dir := newP25Service(t, true)
	ctx := context.Background()
	update := func(m map[uint32]uint32) (*commsv1.UpdateP25ConfigResponse, error) {
		return svc.UpdateP25Config(ctx, &commsv1.UpdateP25ConfigRequest{
			EncryptedTalkGroups: &commsv1.TalkGroupKeys{KeyIds: m},
		})
	}

	_, err := update(map[uint32]uint32{2: 0x1234})
	requireCode(t, err, connect.CodeInvalidArgument) // no key file yet

	require.NoError(t, os.WriteFile(filepath.Join(dir, "keys"),
		[]byte("0x1234 "+strings.Repeat("ab", 32)+"\n"), 0o600))

	_, err = update(map[uint32]uint32{2: 0x9999})
	requireCode(t, err, connect.CodeInvalidArgument) // key ID not in the file

	_, err = update(map[uint32]uint32{9: 0x1234})
	requireCode(t, err, connect.CodeInvalidArgument) // talk group 9 does not exist
	assert.Zero(t, mgr.getEnableCalls())

	resp, err := update(map[uint32]uint32{2: 0x1234})
	require.NoError(t, err)
	assert.Equal(t, map[uint32]uint32{2: 0x1234}, resp.GetConfig().GetEncryptedTalkGroups())
	assert.Equal(t, []uint32{0x1234}, resp.GetConfig().GetKeyIds())
	assert.Equal(t, 1, mgr.getEnableCalls(), "comms restarted")

	resp, err = update(map[uint32]uint32{})
	require.NoError(t, err)
	assert.Empty(t, resp.GetConfig().GetEncryptedTalkGroups(), "an empty map clears every talk group")

	resp, err = svc.UpdateP25Config(ctx, &commsv1.UpdateP25ConfigRequest{RadioId: proto.Uint32(3)})
	require.NoError(t, err)
	assert.Empty(t, resp.GetConfig().GetEncryptedTalkGroups(), "an update without the map leaves it alone")
}

func TestSetTalkGroupName(t *testing.T) {
	svc, mgr, _ := newP25Service(t, true)
	ctx := context.Background()

	resp, err := svc.SetTalkGroupName(ctx, &commsv1.SetTalkGroupNameRequest{Talkgroup: 2, Name: "  Ops  "})
	require.NoError(t, err)
	assert.Equal(t, map[int32]string{2: "Ops"}, resp.GetTalkgroupNames())

	resp, err = svc.SetTalkGroupName(ctx, &commsv1.SetTalkGroupNameRequest{Talkgroup: 2, Name: ""})
	require.NoError(t, err)
	assert.Empty(t, resp.GetTalkgroupNames())

	_, err = svc.SetTalkGroupName(ctx, &commsv1.SetTalkGroupNameRequest{Talkgroup: 9, Name: "x"})
	requireCode(t, err, connect.CodeInvalidArgument)

	_, err = svc.SetTalkGroupName(ctx, &commsv1.SetTalkGroupNameRequest{Talkgroup: 1, Name: "a\tb"})
	requireCode(t, err, connect.CodeInvalidArgument)

	assert.Zero(t, mgr.getEnableCalls(), "names never restart comms")

	_, err = svc.SetTalkGroupName(ctx, &commsv1.SetTalkGroupNameRequest{Talkgroup: 3, Name: "Fire"})
	require.NoError(t, err)

	status, err := svc.GetCommsStatus(ctx, &emptypb.Empty{})
	require.NoError(t, err)
	assert.Equal(t, map[int32]string{3: "Fire"}, status.GetTalkgroupNames(), "every client sees the name")
}

func TestGetCommsStatus_radioID(t *testing.T) {
	svc, _, _ := newP25Service(t, true)
	ctx := context.Background()

	status, err := svc.GetCommsStatus(ctx, &emptypb.Empty{})
	require.NoError(t, err)
	assert.Zero(t, status.GetRadioId(), "unset")

	_, err = svc.UpdateP25Config(ctx, &commsv1.UpdateP25ConfigRequest{RadioId: proto.Uint32(1001)})
	require.NoError(t, err)

	status, err = svc.GetCommsStatus(ctx, &emptypb.Empty{})
	require.NoError(t, err)
	assert.Equal(t, uint32(1001), status.GetRadioId(), "the poll picks up a saved radio ID")
}
