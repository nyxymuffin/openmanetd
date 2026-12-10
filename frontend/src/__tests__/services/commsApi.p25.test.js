// =============================================================================
// commsApi.p25.test.js — P25 config and key container calls
// =============================================================================

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { createRouterTransport, ConnectError, Code } from '@connectrpc/connect';
import { CommsService } from '../../gen/openmanet/comms/v1/comms_service_pb.js';

vi.mock('../../services/connectClient.js', () => ({ transport: {} }));

describe('P25Api', () => {
  beforeEach(() => {
    vi.resetModules();
  });

  async function load(handlers) {
    vi.resetModules(); // a second load in one test gets a fresh client
    const transport = createRouterTransport(({ service }) => {
      service(CommsService, handlers);
    });
    vi.doMock('../../services/connectClient.js', () => ({ transport }));
    return import('../../services/commsApi.js');
  }

  const wireConfig = {
    radioId: 1000,
    keyFile: '/etc/openmanetd/keys',
    keyFilePresent: true,
    encryptedTalkGroups: { 2: 0x1234 },
    keyIds: [0x50, 0x1234],
    fne: {
      enable: true, address: 'fne:1', peerId: 9, identity: 'GW', passwordSet: true, presharedKeySet: false,
      talkGroups: { 2: 31338, 1: 31337 },
    },
  };

  const mapped = {
    radioId: 1000,
    keyFile: '/etc/openmanetd/keys',
    keyFilePresent: true,
    encryptedTalkGroups: { 2: 0x1234 },
    keyIds: [0x50, 0x1234],
    fne: {
      enable: true, address: 'fne:1', peerId: 9, identity: 'GW', passwordSet: true, presharedKeySet: false,
      talkGroups: [{ tg: 1, tgid: 31337 }, { tg: 2, tgid: 31338 }],
    },
  };

  it('fetchP25Config maps and sorts talk groups', async () => {
    const api = await load({ getP25Config: () => ({ config: wireConfig }) });
    expect(await api.fetchP25Config()).toEqual(mapped);
  });

  it('fetchP25Config maps an empty config and errors', async () => {
    let api = await load({ getP25Config: () => ({}) });
    expect(await api.fetchP25Config()).toEqual({
      radioId: 0, keyFile: '', keyFilePresent: false, encryptedTalkGroups: {}, keyIds: [],
      fne: { enable: false, address: '', peerId: 0, identity: '', passwordSet: false, presharedKeySet: false, talkGroups: [] },
    });

    api = await load({ getP25Config: () => { throw new ConnectError('down', Code.Unavailable); } });
    expect(await api.fetchP25Config()).toBeNull();
  });

  it('updateP25Config sends only the given fields', async () => {
    let seen;
    const api = await load({
      updateP25Config: (req) => {
        seen = req;
        return { config: wireConfig };
      },
    });

    const res = await api.updateP25Config({ radioId: 7, fne: mapped.fne, fnePassword: 'pw' });
    expect(res).toEqual({ config: mapped });
    expect(seen.radioId).toBe(7);
    expect(seen.fne.talkGroups).toEqual({ 1: 31337, 2: 31338 });
    expect(seen.fnePassword).toBe('pw');
    expect(seen.fnePresharedKey).toBeUndefined();
    expect(seen.encryptedTalkGroups).toBeUndefined();

    await api.updateP25Config({ encryptedTalkGroups: { 2: 0x1234 } });
    expect(seen.encryptedTalkGroups.keyIds).toEqual({ 2: 0x1234 });
    expect(seen.fne).toBeUndefined();
  });

  it('setTalkGroupName returns the names or the error', async () => {
    let api = await load({ setTalkGroupName: (req) => ({ talkgroupNames: { [req.talkgroup]: req.name } }) });
    expect(await api.setTalkGroupName(2, 'Ops')).toEqual({ names: { 2: 'Ops' } });

    api = await load({ setTalkGroupName: () => { throw new ConnectError('talk group 9 does not exist', Code.InvalidArgument); } });
    expect(await api.setTalkGroupName(9, 'x')).toEqual({ error: 'talk group 9 does not exist' });
  });

  it('updateP25Config returns the server message', async () => {
    const api = await load({
      updateP25Config: () => { throw new ConnectError('the FNE gateway needs a password', Code.InvalidArgument); },
    });
    expect(await api.updateP25Config({ radioId: 1 })).toEqual({ error: 'the FNE gateway needs a password' });
  });

  it('importKeyContainer returns key IDs or the error', async () => {
    let api = await load({ importKeyContainer: (req) => ({ keyIds: [0x50, req.container.length], skipped: 2 }) });
    expect(await api.importKeyContainer(new Uint8Array(4), 'pw')).toEqual({ keyIds: [0x50, 4], skipped: 2 });

    api = await load({ importKeyContainer: () => { throw new ConnectError('ekc: wrong password or damaged container', Code.InvalidArgument); } });
    expect(await api.importKeyContainer(new Uint8Array(4), 'pw')).toEqual({ error: 'ekc: wrong password or damaged container' });
  });
});
