// =============================================================================
// SettingsGroups.test.jsx — MACsec groups page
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
    name: 'Blue',
    groupNumber: 1,
    keyFingerprint: '0123abcd',
    cipherSuite: MacsecCipherSuite.GCM_AES_128,
    enabled: true,
    status: { state: GroupKeyState.SECURED, peerCount: 2, isKeyServer: true },
    ...overrides,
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

beforeEach(() => vi.resetModules());
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe('SettingsGroups', () => {
  it('lists groups with status', async () => {
    await renderWith({ listGroupKeys: () => ({ groups: [group()] }) });

    await waitFor(() => screen.getByText('Blue'));
    expect(screen.getByText('Secured')).toBeInTheDocument();
    expect(screen.getByText('This node')).toBeInTheDocument();
    expect(screen.getByText('0123abcd')).toBeInTheDocument();
    expect(screen.getByText('GCM-AES-128')).toBeInTheDocument();
  });

  it('shows an empty state', async () => {
    await renderWith({ listGroupKeys: () => ({ groups: [] }) });
    await waitFor(() => screen.getByText('No groups on this node.'));
  });

  it('reports a node without group keying', async () => {
    await renderWith({
      listGroupKeys: () => { throw new ConnectError('group keying is not available', Code.FailedPrecondition); },
    });
    await waitFor(() => screen.getByText('Group keying is not available on this node.'));
  });

  it('shows a key only after confirming', async () => {
    const exportGroupKey = vi.fn(() => ({
      payloadText: 'OPENMANETGK1:AAAA',
      svg: SVG,
      payload: { sourceHostname: 'alpha', group: { name: 'Blue', groupNumber: 1, cipherSuite: MacsecCipherSuite.GCM_AES_128 } },
    }));
    const { container } = await renderWith({ listGroupKeys: () => ({ groups: [group()] }), exportGroupKey });

    await waitFor(() => screen.getByText('Blue'));
    fireEvent.click(screen.getByRole('button', { name: 'Show key' }));
    expect(screen.getByText(/Anyone who sees the code can join/)).toBeInTheDocument();
    expect(exportGroupKey).not.toHaveBeenCalled();

    const confirmRow = container.querySelector('.groups-confirm');
    fireEvent.click(within(confirmRow).getByRole('button', { name: 'Show key' }));

    await waitFor(() => screen.getByText('Share Group 1'));
    expect(container.querySelector('.groups-share .lat-qr svg')).not.toBeNull();
    expect(screen.queryByDisplayValue('OPENMANETGK1:AAAA')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Show code text' }));
    expect(screen.getByDisplayValue('OPENMANETGK1:AAAA')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'hide' }));
    expect(screen.queryByText('Share Group 1')).toBeNull();
  });

  it('toggles a group', async () => {
    const setGroupKeyEnabled = vi.fn((req) => ({ group: group({ enabled: req.enabled }) }));
    await renderWith({ listGroupKeys: () => ({ groups: [group()] }), setGroupKeyEnabled });

    await waitFor(() => screen.getByText('Blue'));
    fireEvent.click(screen.getByRole('button', { name: 'Disable group 1' }));

    await waitFor(() => expect(setGroupKeyEnabled).toHaveBeenCalled());
    expect(setGroupKeyEnabled.mock.calls[0][0].groupNumber).toBe(1);
    expect(setGroupKeyEnabled.mock.calls[0][0].enabled).toBe(false);
  });

  it('deletes after confirming', async () => {
    const deleteGroupKey = vi.fn(() => ({}));
    const { container } = await renderWith({ listGroupKeys: () => ({ groups: [group()] }), deleteGroupKey });

    await waitFor(() => screen.getByText('Blue'));
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    expect(deleteGroupKey).not.toHaveBeenCalled();

    fireEvent.click(within(container.querySelector('.groups-confirm')).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(deleteGroupKey).toHaveBeenCalled());
    await waitFor(() => screen.getByText('Deleted Blue.'));
  });

  it('creates a group on the first free number', async () => {
    const generateGroupKey = vi.fn((req) => ({ group: group({ name: req.name, groupNumber: req.groupNumber }) }));
    await renderWith({ listGroupKeys: () => ({ groups: [group()] }), generateGroupKey });

    await waitFor(() => screen.getByText('Blue'));
    const create = screen.getByRole('button', { name: 'Create group' });
    expect(create).toBeDisabled();

    fireEvent.change(screen.getByLabelText('Name'), { target: { value: '  Red  ' } });
    fireEvent.click(create);

    await waitFor(() => expect(generateGroupKey).toHaveBeenCalled());
    const req = generateGroupKey.mock.calls[0][0];
    expect(req.name).toBe('Red');
    expect(req.groupNumber).toBe(2);
    expect(req.cipherSuite).toBe(MacsecCipherSuite.UNSPECIFIED);
    expect(req.enable).toBe(true);
    await waitFor(() => screen.getByText('Created Red as group 2.'));
  });

  it('joins from pasted code and offers replace on conflict', async () => {
    const payload = create(GroupKeyPayloadSchema, {
      sourceHostname: 'bravo',
      group: { name: 'Green', groupNumber: 1, ckn: randomBytes(16), cak: randomBytes(32), cipherSuite: MacsecCipherSuite.GCM_AES_256 },
    });
    const text = 'OPENMANETGK1:' + base64Encode(toBinary(GroupKeyPayloadSchema, payload), 'url');

    const applyGroupKey = vi.fn((req) => {
      if (!req.replaceExisting) {
        throw new ConnectError('group 1 already holds "Blue" (fingerprint 0123abcd)', Code.FailedPrecondition);
      }
      return { group: group({ name: 'Green' }) };
    });
    await renderWith({ listGroupKeys: () => ({ groups: [group()] }), applyGroupKey });

    await waitFor(() => screen.getByText('Blue'));
    fireEvent.click(screen.getByRole('button', { name: 'Paste code' }));
    fireEvent.change(screen.getByLabelText('Code text'), { target: { value: text } });
    fireEvent.click(screen.getByRole('button', { name: 'Use code' }));

    expect(screen.getByText('Green')).toBeInTheDocument();
    expect(screen.getByText('bravo')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Join group' }));
    await waitFor(() => screen.getByText(/already holds "Blue"/));

    fireEvent.click(screen.getByRole('button', { name: 'Replace stored group' }));
    await waitFor(() => screen.getByText('Joined Green as group 1.'));
    expect(applyGroupKey).toHaveBeenCalledTimes(2);
    expect(applyGroupKey.mock.calls[1][0].replaceExisting).toBe(true);
  });

  it('rejects a mesh code in the group scanner', async () => {
    await renderWith({ listGroupKeys: () => ({ groups: [] }) });

    await waitFor(() => screen.getByText('No groups on this node.'));
    fireEvent.click(screen.getByRole('button', { name: 'Paste code' }));
    fireEvent.change(screen.getByLabelText('Code text'), { target: { value: 'OPENMANET1:AAAA' } });
    fireEvent.click(screen.getByRole('button', { name: 'Use code' }));

    expect(screen.getByRole('alert')).toHaveTextContent('This QR code is not an OpenMANET group key.');
  });
});

describe('SettingsGroups share timeout', () => {
  it('hides a shown key by itself', async () => {
    const exportGroupKey = () => ({
      payloadText: 'OPENMANETGK1:AAAA',
      svg: SVG,
      payload: { sourceHostname: 'alpha', group: { name: 'Blue', groupNumber: 1, cipherSuite: MacsecCipherSuite.GCM_AES_128 } },
    });
    const { container } = await renderWith(
      { listGroupKeys: () => ({ groups: [group()] }), exportGroupKey },
      { shareTimeoutMs: 50 },
    );

    await waitFor(() => screen.getByText('Blue'));
    fireEvent.click(screen.getByRole('button', { name: 'Show key' }));
    fireEvent.click(within(container.querySelector('.groups-confirm')).getByRole('button', { name: 'Show key' }));

    await waitFor(() => screen.getByText('Share Group 1'));
    await waitFor(() => expect(screen.queryByText('Share Group 1')).toBeNull());
  });
});
