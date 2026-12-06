// =============================================================================
// SettingsGroups.test.jsx — this node's MACsec group page
// =============================================================================

import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';
import { create, toBinary } from '@bufbuild/protobuf';
import { base64Encode } from '@bufbuild/protobuf/wire';
import { Code, ConnectError, createRouterTransport } from '@connectrpc/connect';
import { GroupKeyService } from '../../gen/openmanet/group_key/v1/group_key_service_pb.js';
import {
  GroupKeyPayloadSchema,
  GroupKeyState,
  MacsecCipherSuite,
} from '../../gen/openmanet/group_key/v1/group_key_pb.js';

vi.mock('../../services/connectClient.js', () => ({ transport: {} }));

const SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><path fill="currentColor" d="M0 0h1v1h-1z"/></svg>';

function group(overrides = {}) {
  return {
    name: 'CT',
    groupId: '37D9',
    vlanId: 3566,
    subnet: '10.102.0.0/16',
    keyFingerprint: '0123abcd',
    cipherSuite: MacsecCipherSuite.GCM_AES_128,
    enabled: true,
    status: { state: GroupKeyState.SECURED, peerCount: 2, isKeyServer: true },
    ...overrides,
  };
}

function exported() {
  return {
    payloadText: 'OPENMANETGK2:AAAA',
    svg: SVG,
    payload: { sourceHostname: 'alpha', group: { name: 'CT', cipherSuite: MacsecCipherSuite.GCM_AES_128 } },
  };
}

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

async function renderWith(handlers, props = {}) {
  vi.resetModules();
  const transport = createRouterTransport(({ service }) => { service(GroupKeyService, handlers); });
  vi.doMock('../../services/connectClient.js', () => ({ transport }));
  const { default: SettingsGroups } = await import('../../pages/SettingsGroups.jsx');
  return render(<SettingsGroups {...props} />);
}

const inGroup = () => ({ group: group() });
const noGroup = () => ({});

beforeEach(() => vi.resetModules());
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe('SettingsGroups', () => {
  it('shows the group with its ID, subnet and status', async () => {
    await renderWith({ getGroupKey: inGroup });

    await waitFor(() => screen.getByText('CT · 37D9'));
    expect(screen.getByText('Secured')).toBeInTheDocument();
    expect(screen.getByText('This node')).toBeInTheDocument();
    expect(screen.getByText('0123abcd')).toBeInTheDocument();
    expect(screen.getByText('GCM-AES-128')).toBeInTheDocument();
    expect(screen.getByText('10.102.0.0/16')).toBeInTheDocument();
    expect(screen.getByText('3566')).toBeInTheDocument();
  });

  it('shows a node without a group', async () => {
    await renderWith({ getGroupKey: noGroup });
    await waitFor(() => screen.getByText('This node is not in a group.'));
    expect(screen.queryByRole('button', { name: 'Show key' })).toBeNull();
  });

  it('reports a node without group keying', async () => {
    await renderWith({
      getGroupKey: () => { throw new ConnectError('group keying is not available', Code.FailedPrecondition); },
    });
    await waitFor(() => screen.getByText('Group keying is not available on this node.'));
  });

  it('shows a key only after confirming', async () => {
    const exportGroupKey = vi.fn(exported);
    const { container } = await renderWith({ getGroupKey: inGroup, exportGroupKey });

    await waitFor(() => screen.getByText('CT · 37D9'));
    fireEvent.click(screen.getByRole('button', { name: 'Show key' }));
    expect(screen.getByText(/Anyone who sees the code can join/)).toBeInTheDocument();
    expect(exportGroupKey).not.toHaveBeenCalled();

    const confirmRow = container.querySelector('.groups-confirm');
    fireEvent.click(within(confirmRow).getByRole('button', { name: 'Show key' }));

    await waitFor(() => screen.getByText('Share CT'));
    expect(container.querySelector('.groups-share .lat-qr svg')).not.toBeNull();
    expect(screen.queryByDisplayValue('OPENMANETGK2:AAAA')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Show code text' }));
    expect(screen.getByDisplayValue('OPENMANETGK2:AAAA')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'hide' }));
    expect(screen.queryByText('Share CT')).toBeNull();
  });

  it('toggles the group', async () => {
    const setGroupKeyEnabled = vi.fn((req) => ({ group: group({ enabled: req.enabled }) }));
    await renderWith({ getGroupKey: inGroup, setGroupKeyEnabled });

    await waitFor(() => screen.getByText('CT · 37D9'));
    fireEvent.click(screen.getByRole('button', { name: 'Disable group CT' }));

    await waitFor(() => expect(setGroupKeyEnabled).toHaveBeenCalled());
    expect(setGroupKeyEnabled.mock.calls[0][0].enabled).toBe(false);
  });

  it('leaves the group after confirming', async () => {
    const deleteGroupKey = vi.fn(() => ({}));
    const { container } = await renderWith({ getGroupKey: inGroup, deleteGroupKey });

    await waitFor(() => screen.getByText('CT · 37D9'));
    fireEvent.click(screen.getByRole('button', { name: 'Leave group' }));
    expect(screen.getByText(/erases its key from this node/)).toBeInTheDocument();
    expect(deleteGroupKey).not.toHaveBeenCalled();

    fireEvent.click(within(container.querySelector('.groups-confirm')).getByRole('button', { name: 'Leave group' }));
    await waitFor(() => expect(deleteGroupKey).toHaveBeenCalled());
    await waitFor(() => screen.getByText('Left CT.'));
  });

  it('creates a group', async () => {
    const generateGroupKey = vi.fn((req) => ({ group: group({ name: req.name, groupId: 'E94B' }) }));
    await renderWith({ getGroupKey: noGroup, generateGroupKey });

    await waitFor(() => screen.getByText('This node is not in a group.'));
    const createBtn = screen.getByRole('button', { name: 'Create group' });
    expect(createBtn).toBeDisabled();

    fireEvent.change(screen.getByLabelText('Name'), { target: { value: '  TA  ' } });
    fireEvent.click(createBtn);

    await waitFor(() => expect(generateGroupKey).toHaveBeenCalled());
    const req = generateGroupKey.mock.calls[0][0];
    expect(req.name).toBe('TA');
    expect(req.cipherSuite).toBe(MacsecCipherSuite.UNSPECIFIED);
    expect(req.enable).toBe(true);
    expect(req.replaceExisting).toBe(false);
    await waitFor(() => screen.getByText('Created TA · E94B.'));
  });

  it('asks before a new group replaces the current one', async () => {
    const generateGroupKey = vi.fn((req) => {
      if (!req.replaceExisting) {
        throw new ConnectError('this node is already in group "CT" (fingerprint 0123abcd)', Code.FailedPrecondition);
      }
      return { group: group({ name: 'TA', groupId: 'E94B' }) };
    });
    await renderWith({ getGroupKey: inGroup, generateGroupKey });

    await waitFor(() => screen.getByText('CT · 37D9'));
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'TA' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create group' }));

    await waitFor(() => screen.getByText(/already in group "CT"/));
    fireEvent.click(screen.getByRole('button', { name: 'Replace CT' }));

    await waitFor(() => screen.getByText('Created TA · E94B.'));
    expect(generateGroupKey).toHaveBeenCalledTimes(2);
    expect(generateGroupKey.mock.calls[1][0].replaceExisting).toBe(true);
  });

  it('joins from pasted code and offers replace on conflict', async () => {
    const payload = create(GroupKeyPayloadSchema, {
      sourceHostname: 'bravo',
      group: { name: 'DPS', ckn: randomBytes(16), cak: randomBytes(32), cipherSuite: MacsecCipherSuite.GCM_AES_256 },
    });
    const text = 'OPENMANETGK2:' + base64Encode(toBinary(GroupKeyPayloadSchema, payload), 'url');

    const applyGroupKey = vi.fn((req) => {
      if (!req.replaceExisting) {
        throw new ConnectError('this node is already in group "CT" (fingerprint 0123abcd)', Code.FailedPrecondition);
      }
      return { group: group({ name: 'DPS', groupId: '09F7' }) };
    });
    await renderWith({ getGroupKey: inGroup, applyGroupKey });

    await waitFor(() => screen.getByText('CT · 37D9'));
    fireEvent.click(screen.getByRole('button', { name: 'Paste code' }));
    fireEvent.change(screen.getByLabelText('Code text'), { target: { value: text } });
    fireEvent.click(screen.getByRole('button', { name: 'Use code' }));

    expect(screen.getByText('DPS')).toBeInTheDocument();
    expect(screen.getByText('bravo')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Join group' }));
    await waitFor(() => screen.getByText(/already in group "CT"/));

    fireEvent.click(screen.getByRole('button', { name: 'Replace CT' }));
    await waitFor(() => screen.getByText('Joined DPS · 09F7.'));
    expect(applyGroupKey).toHaveBeenCalledTimes(2);
    expect(applyGroupKey.mock.calls[1][0].replaceExisting).toBe(true);
  });

  it('rejects a mesh code in the group scanner', async () => {
    await renderWith({ getGroupKey: noGroup });

    await waitFor(() => screen.getByText('This node is not in a group.'));
    fireEvent.click(screen.getByRole('button', { name: 'Paste code' }));
    fireEvent.change(screen.getByLabelText('Code text'), { target: { value: 'OPENMANET1:AAAA' } });
    fireEvent.click(screen.getByRole('button', { name: 'Use code' }));

    expect(screen.getByRole('alert')).toHaveTextContent('This QR code is not an OpenMANET group key.');
  });

  it('explains an old numbered-group code', async () => {
    await renderWith({ getGroupKey: noGroup });

    await waitFor(() => screen.getByText('This node is not in a group.'));
    fireEvent.click(screen.getByRole('button', { name: 'Paste code' }));
    fireEvent.change(screen.getByLabelText('Code text'), { target: { value: 'OPENMANETGK1:AAAA' } });
    fireEvent.click(screen.getByRole('button', { name: 'Use code' }));

    expect(screen.getByRole('alert')).toHaveTextContent(/older build with numbered groups/);
  });
});

describe('SettingsGroups share timeout', () => {
  it('hides a shown key by itself', async () => {
    const { container } = await renderWith(
      { getGroupKey: inGroup, exportGroupKey: exported },
      { shareTimeoutMs: 50 },
    );

    await waitFor(() => screen.getByText('CT · 37D9'));
    fireEvent.click(screen.getByRole('button', { name: 'Show key' }));
    fireEvent.click(within(container.querySelector('.groups-confirm')).getByRole('button', { name: 'Show key' }));

    await waitFor(() => screen.getByText('Share CT'));
    await waitFor(() => expect(screen.queryByText('Share CT')).toBeNull());
  });
});
