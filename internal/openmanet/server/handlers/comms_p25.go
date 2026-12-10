package handlers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"

	"connectrpc.com/connect"

	commsv1 "github.com/openmanet/openmanetd/internal/api/openmanet/comms/v1"
	"github.com/openmanet/openmanetd/internal/comms"
	"github.com/openmanet/openmanetd/internal/comms/ekc"
	"github.com/openmanet/openmanetd/internal/config"
)

// p25ConfigToProto maps the radio ID and FNE settings onto the wire. Secrets
// are reported only as set or not set.
func (c *CommsService) p25ConfigToProto() *commsv1.P25Config {
	f := c.Cfg.GetCommsFNE()
	pwSet, pskSet := comms.FNESecretsState(f.SecretFile)

	tgs, err := comms.ParseFNETalkGroups(f.TalkGroups)
	if err != nil {
		c.Log.Warn().Err(err).Msg("comms.fne.talkGroups is invalid")
	}

	wire := make(map[uint32]uint32, len(tgs))
	for tg, id := range tgs {
		wire[uint32(tg)] = id //nolint:gosec // validated 1-64
	}

	keyFile := c.Cfg.GetCommsKeyFile()
	_, statErr := os.Stat(keyFile)

	return &commsv1.P25Config{
		RadioId: uint32(max(c.Cfg.GetCommsRadioID(), 0)), //nolint:gosec // validated 0-0xFFFFFF
		Fne: &commsv1.FNEConfig{
			Enable:          f.Enable,
			Address:         f.Address,
			PeerId:          uint32(max(f.PeerID, 0)), //nolint:gosec // validated uint32
			Identity:        f.Identity,
			TalkGroups:      wire,
			PasswordSet:     pwSet,
			PresharedKeySet: pskSet,
		},
		KeyFile:        keyFile,
		KeyFilePresent: statErr == nil,
	}
}

// GetP25Config returns the radio ID and FNE gateway settings.
func (c *CommsService) GetP25Config(_ context.Context, _ *commsv1.GetP25ConfigRequest) (*commsv1.GetP25ConfigResponse, error) {
	return &commsv1.GetP25ConfigResponse{Config: c.p25ConfigToProto()}, nil
}

// UpdateP25Config validates and persists a partial radio ID / FNE update,
// writes any secrets to the FNE secret file, and restarts comms if it is
// running so the change takes effect.
func (c *CommsService) UpdateP25Config(_ context.Context, req *commsv1.UpdateP25ConfigRequest) (*commsv1.UpdateP25ConfigResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	radioID := c.Cfg.GetCommsRadioID()
	if req.RadioId != nil {
		radioID = int(req.GetRadioId())
	}

	cur := c.Cfg.GetCommsFNE()
	f := cur

	if w := req.GetFne(); w != nil {
		f = config.CommsFNE{
			Enable: w.GetEnable(), Address: w.GetAddress(), PeerID: int(w.GetPeerId()),
			Identity: w.GetIdentity(), SecretFile: cur.SecretFile,
			TalkGroups: make(map[string]any, len(w.GetTalkGroups())),
		}

		for tg, id := range w.GetTalkGroups() {
			f.TalkGroups[strconv.FormatUint(uint64(tg), 10)] = int(id)
		}
	}

	if err := comms.ValidateP25(radioID, f); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	hasPW, _ := comms.FNESecretsState(f.SecretFile)
	if req.FnePassword != nil {
		hasPW = req.GetFnePassword() != ""
	}

	if f.Enable && !hasPW {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the FNE gateway needs a password"))
	}

	if req.FnePassword != nil || req.FnePresharedKey != nil {
		var psk *[]byte
		if req.FnePresharedKey != nil {
			psk = &req.FnePresharedKey
		}

		if err := comms.UpdateFNESecrets(f.SecretFile, req.FnePassword, psk); err != nil {
			if errors.Is(err, comms.ErrBadSecret) {
				return nil, connect.NewError(connect.CodeInvalidArgument, err)
			}

			c.Log.Error().Err(err).Msg("Failed to write the FNE secret file")

			return nil, connect.NewError(connect.CodeInternal, errors.New("failed to save the FNE secrets"))
		}
	}

	var fnePtr *config.CommsFNE
	if req.GetFne() != nil {
		fnePtr = &f
	}

	var ridPtr *int
	if req.RadioId != nil {
		ridPtr = &radioID
	}

	if err := c.Cfg.PersistCommsP25(ridPtr, fnePtr); err != nil {
		c.Log.Error().Err(err).Msg("Failed to persist the P25 config")

		return nil, connect.NewError(connect.CodeInternal, errors.New("failed to persist the P25 config"))
	}

	if err := c.restartComms(); err != nil {
		return nil, err
	}

	return &commsv1.UpdateP25ConfigResponse{Config: c.p25ConfigToProto()}, nil
}

// ImportKeyContainer unlocks a .ekc container, replaces the node's key file
// with its AES-256 traffic keys and restarts comms if it is running. When
// comms.encryption.keyFile names a container, the keys go to the default
// key file and the config is pointed there.
func (c *CommsService) ImportKeyContainer(_ context.Context, req *commsv1.ImportKeyContainerRequest) (*commsv1.ImportKeyContainerResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	target := c.Cfg.GetCommsKeyFile()
	if comms.IsEKC(target) {
		target = config.DefaultCommsKeyFile
	}

	ids, skipped, err := comms.ImportKeyContainer(req.GetContainer(), req.GetPassword(), target)

	switch {
	case errors.Is(err, ekc.ErrPassword), errors.Is(err, ekc.ErrFormat):
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	case err != nil:
		c.Log.Error().Err(err).Msg("Failed to import the key container")

		return nil, connect.NewError(connect.CodeInternal, errors.New("failed to save the keys"))
	}

	if target != c.Cfg.GetCommsKeyFile() {
		if pErr := c.Cfg.PersistCommsKeyFile(target); pErr != nil {
			c.Log.Error().Err(pErr).Msg("Failed to persist comms.encryption.keyFile")

			return nil, connect.NewError(connect.CodeInternal, errors.New("keys saved, but the config could not be updated"))
		}
	}

	c.Log.Info().Int("keys", len(ids)).Int("skipped", skipped).Msg("Imported a key container")

	if err = c.restartComms(); err != nil {
		return nil, err
	}

	resp := &commsv1.ImportKeyContainerResponse{
		KeyIds:  make([]uint32, len(ids)),
		Skipped: uint32(skipped), //nolint:gosec // a count
	}
	for i, id := range ids {
		resp.KeyIds[i] = uint32(id)
	}

	return resp, nil
}

// restartComms restarts a running comms subsystem so it reloads its config
// and keys. Callers hold c.mu.
func (c *CommsService) restartComms() error {
	if c.CommsManager == nil || !c.Cfg.GetCommsEnable() {
		return nil
	}

	c.CommsManager.Disable()

	if err := c.CommsManager.Enable(); err != nil {
		c.Log.Error().Err(err).Msg("Failed to restart comms")

		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("saved, but comms did not restart: %w", err))
	}

	return nil
}
