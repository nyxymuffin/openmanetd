// =============================================================================
// P25Panel.test.jsx — radio ID, FNE gateway and key container panel
// =============================================================================

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import React from 'react';

const fetchP25Config = vi.fn();
const updateP25Config = vi.fn();
const importKeyContainer = vi.fn();

vi.mock('../../services/commsApi.js', () => ({
  fetchP25Config: (...a) => fetchP25Config(...a),
  updateP25Config: (...a) => updateP25Config(...a),
  importKeyContainer: (...a) => importKeyContainer(...a),
}));

import P25Panel from '../../pages/P25Panel.jsx';

function config(overrides = {}) {
  return {
    radioId: 1000,
    keyFile: '/etc/openmanetd/keys',
    keyFilePresent: false,
    encryptedTalkGroups: {},
    keyIds: [],
    fne: {
      enable: false, address: '', peerId: 0, identity: '', passwordSet: false, presharedKeySet: false, talkGroups: [],
    },
    ...overrides,
  };
}

describe('P25Panel', () => {
  beforeEach(() => {
    fetchP25Config.mockReset();
    updateP25Config.mockReset();
    importKeyContainer.mockReset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows an error when the config cannot load', async () => {
    fetchP25Config.mockResolvedValue(null);
    render(<P25Panel />);
    expect(await screen.findByText(/P25 settings unavailable/)).toBeTruthy();
  });

  it('hides the gateway fields until the gateway is on', async () => {
    fetchP25Config.mockResolvedValue(config());
    render(<P25Panel />);
    expect(await screen.findByLabelText('Radio ID')).toHaveProperty('value', '1000');
    expect(screen.queryByLabelText('FNE address')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /FNE gateway/ }));
    expect(screen.getByLabelText('FNE address')).toBeTruthy();
    expect(screen.getByLabelText(/FNE password · NOT SET/)).toBeTruthy();
  });

  it('saves the gateway and clears the typed secrets', async () => {
    fetchP25Config.mockResolvedValue(config());
    const saved = config({
      fne: { enable: true, address: 'fne:1', peerId: 9, identity: '', passwordSet: true, presharedKeySet: false, talkGroups: [{ tg: 1, tgid: 31337 }] },
    });
    updateP25Config.mockResolvedValue({ config: saved });
    render(<P25Panel />);

    fireEvent.click(await screen.findByRole('button', { name: /FNE gateway/ }));
    fireEvent.change(screen.getByLabelText('FNE address'), { target: { value: 'fne:1' } });
    fireEvent.change(screen.getByLabelText('Peer ID'), { target: { value: '9' } });
    fireEvent.change(screen.getByLabelText(/FNE password/), { target: { value: 'hunter2' } });
    fireEvent.click(screen.getByRole('button', { name: '+ Add talk group' }));
    fireEvent.change(screen.getByLabelText('Row 1 channel'), { target: { value: '1' } });
    fireEvent.change(screen.getByLabelText('Row 1 P25 talk group ID'), { target: { value: '31337' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    expect(await screen.findByText('Saved.')).toBeTruthy();
    expect(updateP25Config).toHaveBeenCalledWith({
      radioId: 1000,
      fnePassword: 'hunter2',
      fne: { enable: true, address: 'fne:1', peerId: 9, identity: '', talkGroups: [{ tg: 1, tgid: 31337 }] },
    });
    expect(screen.getByLabelText(/FNE password · SET/)).toHaveProperty('value', '');
  });

  it('shows validation and server errors without saving', async () => {
    fetchP25Config.mockResolvedValue(config());
    updateP25Config.mockResolvedValue({ error: 'the gateway needs comms.radioId' });
    render(<P25Panel />);

    fireEvent.change(await screen.findByLabelText('Radio ID'), { target: { value: '99999999' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/Radio ID must be/)).toBeTruthy();
    expect(updateP25Config).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText('Radio ID'), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('the gateway needs comms.radioId')).toBeTruthy();
  });

  it('imports a key container', async () => {
    fetchP25Config.mockResolvedValueOnce(config()).mockResolvedValueOnce(config({ keyFilePresent: true }));
    importKeyContainer.mockResolvedValue({ keyIds: [0x50, 0x1234], skipped: 1 });
    render(<P25Panel />);

    const importBtn = await screen.findByRole('button', { name: 'Import keys' });
    expect(importBtn).toHaveProperty('disabled', true);
    expect(screen.getByText(/MISSING/)).toBeTruthy();

    const file = new File([new Uint8Array([1, 2, 3, 4])], 'keys.ekc');
    fireEvent.change(screen.getByLabelText(/Key container/), { target: { files: [file] } });
    fireEvent.change(screen.getByLabelText('Container password'), { target: { value: 'pw' } });
    fireEvent.click(importBtn);

    expect(await screen.findByText('Loaded AES-256 keys 0x0050, 0x1234 · 1 unusable key skipped.')).toBeTruthy();
    expect(importKeyContainer).toHaveBeenCalledWith(new Uint8Array([1, 2, 3, 4]), 'pw');
    await waitFor(() => expect(screen.getByText(/PRESENT/)).toBeTruthy());
    expect(screen.getByLabelText('Container password')).toHaveProperty('value', '');
  });

  it('binds talk groups to key IDs', async () => {
    fetchP25Config.mockResolvedValue(config({ keyIds: [0x50, 0x1234], encryptedTalkGroups: { 2: 0x50 } }));
    updateP25Config.mockResolvedValue({ config: config({ keyIds: [0x50, 0x1234], encryptedTalkGroups: { 3: 0x1234 } }) });
    render(<P25Panel channelNames={{ 3: 'Fire' }} />);

    expect(await screen.findByLabelText('CH 2')).toHaveProperty('value', '0050');
    expect(screen.getByText(/Keys on this node: 0050, 1234/)).toBeTruthy();

    fireEvent.change(screen.getByLabelText('CH 2'), { target: { value: '' } });
    fireEvent.change(screen.getByLabelText('CH 3 · Fire'), { target: { value: '0x1234' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save encryption' }));

    await waitFor(() => expect(updateP25Config).toHaveBeenCalledWith({ encryptedTalkGroups: { 3: 0x1234 } }));
    expect(await screen.findByLabelText('CH 3 · Fire')).toHaveProperty('value', '1234');
    expect(screen.getByLabelText('CH 2')).toHaveProperty('value', '');
  });

  it('rejects a bad key ID without saving', async () => {
    fetchP25Config.mockResolvedValue(config());
    render(<P25Panel />);

    fireEvent.change(await screen.findByLabelText('CH 1'), { target: { value: 'xyz' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save encryption' }));

    expect(await screen.findByText(/CH 1: the key ID must be/)).toBeTruthy();
    expect(screen.getByText(/import keys first/)).toBeTruthy();
    expect(updateP25Config).not.toHaveBeenCalled();
  });

  it('reports the radio ID on load and after a save', async () => {
    fetchP25Config.mockResolvedValue(config());
    updateP25Config.mockResolvedValue({ config: config({ radioId: 2002 }) });
    const onRadioId = vi.fn();
    render(<P25Panel onRadioId={onRadioId} />);

    await waitFor(() => expect(onRadioId).toHaveBeenCalledWith(1000));
    fireEvent.change(screen.getByLabelText('Radio ID'), { target: { value: '2002' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(onRadioId).toHaveBeenLastCalledWith(2002));
  });
});
