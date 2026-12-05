import { describe, it, expect } from 'vitest';
import { create, toBinary } from '@bufbuild/protobuf';
import { base64Encode } from '@bufbuild/protobuf/wire';
import {
  GroupKeyPayloadSchema,
  GroupKeyState,
  MacsecCipherSuite,
} from '../../gen/openmanet/group_key/v1/group_key_pb.js';
import {
  cipherLabel,
  decodeGroupKeyText,
  freeGroupNumbers,
  GROUP_KEY_PREFIX,
  GroupKeyError,
  keyServerLabel,
  stateInfo,
} from '../../utils/groupKey.js';

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

function encode(payload) {
  return GROUP_KEY_PREFIX + base64Encode(toBinary(GroupKeyPayloadSchema, payload), 'url');
}

function samplePayload() {
  return create(GroupKeyPayloadSchema, {
    sourceHostname: 'alpha',
    group: {
      name: 'Blue',
      groupNumber: 3,
      ckn: randomBytes(16),
      cak: randomBytes(32),
      cipherSuite: MacsecCipherSuite.GCM_AES_128,
    },
  });
}

function codeOf(fn) {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(GroupKeyError);
    return err.code;
  }
  throw new Error('expected a GroupKeyError');
}

describe('decodeGroupKeyText', () => {
  it('round-trips a payload and trims whitespace', () => {
    const p = samplePayload();
    const got = decodeGroupKeyText(`  ${encode(p)}\n`);
    expect(got.sourceHostname).toBe('alpha');
    expect(got.group.groupNumber).toBe(3);
    expect(got.group.cak).toEqual(p.group.cak);
  });

  it('rejects other codes', () => {
    expect(codeOf(() => decodeGroupKeyText(''))).toBe('not-group-key');
    expect(codeOf(() => decodeGroupKeyText(null))).toBe('not-group-key');
    expect(codeOf(() => decodeGroupKeyText('OPENMANET1:AAAA'))).toBe('not-group-key');
    expect(codeOf(() => decodeGroupKeyText('WIFI:S:x;;'))).toBe('not-group-key');
  });

  it('flags a newer version', () => {
    expect(codeOf(() => decodeGroupKeyText('OPENMANETGK2:AAAA'))).toBe('unsupported-version');
  });

  it('flags corrupt bodies', () => {
    expect(codeOf(() => decodeGroupKeyText(GROUP_KEY_PREFIX))).toBe('corrupt');
    expect(codeOf(() => decodeGroupKeyText(`${GROUP_KEY_PREFIX}_____w`))).toBe('corrupt');
    const noGroup = create(GroupKeyPayloadSchema, { sourceHostname: 'alpha' });
    expect(codeOf(() => decodeGroupKeyText(encode(noGroup)))).toBe('corrupt');
  });
});

describe('freeGroupNumbers', () => {
  it('lists unused numbers 1-8', () => {
    expect(freeGroupNumbers(null)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(freeGroupNumbers([])).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(freeGroupNumbers([{ groupNumber: 1 }, { groupNumber: 8 }])).toEqual([2, 3, 4, 5, 6, 7]);
    const all = [1, 2, 3, 4, 5, 6, 7, 8].map(groupNumber => ({ groupNumber }));
    expect(freeGroupNumbers(all)).toEqual([]);
  });
});

describe('labels', () => {
  it('names ciphers', () => {
    expect(cipherLabel(MacsecCipherSuite.GCM_AES_128)).toBe('GCM-AES-128');
    expect(cipherLabel(MacsecCipherSuite.GCM_AES_256)).toBe('GCM-AES-256');
    expect(cipherLabel(MacsecCipherSuite.UNSPECIFIED)).toBe('—');
  });

  it('maps states to a label and tone', () => {
    expect(stateInfo(GroupKeyState.SECURED)).toEqual({ label: 'Secured', tone: 'ok' });
    expect(stateInfo(GroupKeyState.FAILED)).toEqual({ label: 'Failed', tone: 'crit' });
    expect(stateInfo(GroupKeyState.NO_PEERS).tone).toBe('warn');
    expect(stateInfo(GroupKeyState.DISABLED).tone).toBe('muted');
    expect(stateInfo(99).label).toBe('Unknown');
  });

  it('describes the key server', () => {
    expect(keyServerLabel(null)).toBe('—');
    expect(keyServerLabel({ isKeyServer: true })).toBe('This node');
    expect(keyServerLabel({ isKeyServer: false, keyServerMac: '02:00:00:00:00:01' })).toBe('02:00:00:00:00:01');
    expect(keyServerLabel({ isKeyServer: false, keyServerMac: '' })).toBe('—');
  });
});
