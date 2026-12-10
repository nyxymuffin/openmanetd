// =============================================================================
// p25Form.test.js — P25 / FNE settings form validation
// =============================================================================

import { describe, it, expect } from 'vitest';
import { buildRequest, hexToBytes } from '../../utils/p25Form.js';

function form(overrides = {}) {
  return {
    radioId: '1000',
    enable: true,
    address: ' fne.example:62031 ',
    peerId: '9000',
    identity: 'GW',
    talkGroups: [{ tg: '1', tgid: '31337' }],
    ...overrides,
  };
}

describe('P25Form', () => {
  it('builds a full request, trimming text', () => {
    expect(buildRequest(form(), '', '', false)).toEqual({
      req: {
        radioId: 1000,
        fne: { enable: true, address: 'fne.example:62031', peerId: 9000, identity: 'GW', talkGroups: [{ tg: 1, tgid: 31337 }] },
      },
    });
  });

  it('blank radio and peer IDs mean 0', () => {
    const { req } = buildRequest(form({ radioId: '', peerId: '', talkGroups: [] }), '', '', false);
    expect(req.radioId).toBe(0);
    expect(req.fne.peerId).toBe(0);
    expect(req.fne.talkGroups).toEqual([]);
  });

  it('sends secrets only when typed, and an empty key to clear', () => {
    const psk = 'ab'.repeat(32);
    const { req } = buildRequest(form(), 'pw', psk, false);
    expect(req.fnePassword).toBe('pw');
    expect(req.fnePresharedKey).toEqual(new Uint8Array(32).fill(0xab));

    const cleared = buildRequest(form(), '', psk, true).req;
    expect(cleared.fnePresharedKey).toEqual(new Uint8Array(0));
    expect('fnePassword' in cleared).toBe(false);
  });

  it.each([
    ['radio ID too big', form({ radioId: '16777216' }), /Radio ID/],
    ['radio ID not a number', form({ radioId: '12a' }), /Radio ID/],
    ['channel 0', form({ talkGroups: [{ tg: '0', tgid: '1' }] }), /channel 1–64/],
    ['channel 65', form({ talkGroups: [{ tg: '65', tgid: '1' }] }), /channel 1–64/],
    ['empty TGID', form({ talkGroups: [{ tg: '1', tgid: '' }] }), /channel 1–64/],
    ['negative peer ID', form({ peerId: '-1' }), /Peer ID/],
  ])('rejects %s', (_, f, msg) => {
    expect(buildRequest(f, '', '', false).error).toMatch(msg);
  });

  it('rejects a malformed key', () => {
    expect(buildRequest(form(), '', 'zz'.repeat(32), false).error).toMatch(/64 hex digits/);
    expect(buildRequest(form(), '', 'ab', false).error).toMatch(/64 hex digits/);
  });

  it('hexToBytes', () => {
    expect(hexToBytes(` ${'0F'.repeat(32)} `)).toEqual(new Uint8Array(32).fill(15));
    expect(hexToBytes('')).toBeNull();
    expect(hexToBytes('0'.repeat(63))).toBeNull();
  });
});

describe('P25Encryption', () => {
  it('maps hex key IDs and skips clear channels', async () => {
    const { buildEncryption } = await import('../../utils/p25Form.js');
    expect(buildEncryption({ 1: '', 2: '1234', 3: '0x50', 4: ' ffff ' })).toEqual({ map: { 2: 0x1234, 3: 0x50, 4: 0xffff } });
    expect(buildEncryption({})).toEqual({ map: {} });
  });

  it.each(['0', '0x0000', '12345', 'zz', '-1'])('rejects %s', async (text) => {
    const { buildEncryption } = await import('../../utils/p25Form.js');
    expect(buildEncryption({ 2: text }).error).toMatch(/CH 2/);
  });

  it('formats key IDs', async () => {
    const { keyIdHex } = await import('../../utils/p25Form.js');
    expect(keyIdHex(0x50)).toBe('0050');
    expect(keyIdHex(0xffff)).toBe('FFFF');
  });
});
