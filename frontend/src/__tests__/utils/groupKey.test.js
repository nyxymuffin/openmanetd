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
  GROUP_KEY_PREFIX,
  GroupKeyError,
  groupTitle,
  isOutsideGroup,
  keyLeaderLabel,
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
      name: 'CT',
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
  it('uses the version 2 prefix', () => {
    expect(GROUP_KEY_PREFIX).toBe('OPENMANETGK2:');
  });

  it('round-trips a payload and trims whitespace', () => {
    const p = samplePayload();
    const got = decodeGroupKeyText(`  ${encode(p)}\n`);
    expect(got.sourceHostname).toBe('alpha');
    expect(got.group.name).toBe('CT');
    expect(got.group.cak).toEqual(p.group.cak);
  });

  it('rejects other codes', () => {
    expect(codeOf(() => decodeGroupKeyText(''))).toBe('not-group-key');
    expect(codeOf(() => decodeGroupKeyText(null))).toBe('not-group-key');
    expect(codeOf(() => decodeGroupKeyText('OPENMANET1:AAAA'))).toBe('not-group-key');
    expect(codeOf(() => decodeGroupKeyText('WIFI:S:x;;'))).toBe('not-group-key');
  });

  it('tells old numbered-group codes from newer ones', () => {
    expect(codeOf(() => decodeGroupKeyText('OPENMANETGK1:AAAA'))).toBe('old-version');
    expect(codeOf(() => decodeGroupKeyText('OPENMANETGK3:AAAA'))).toBe('unsupported-version');
  });

  it('flags corrupt bodies', () => {
    expect(codeOf(() => decodeGroupKeyText(GROUP_KEY_PREFIX))).toBe('corrupt');
    expect(codeOf(() => decodeGroupKeyText(`${GROUP_KEY_PREFIX}_____w`))).toBe('corrupt');
    const noGroup = create(GroupKeyPayloadSchema, { sourceHostname: 'alpha' });
    expect(codeOf(() => decodeGroupKeyText(encode(noGroup)))).toBe('corrupt');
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

  it('describes the key leader', () => {
    expect(keyLeaderLabel(null)).toBe('—');
    expect(keyLeaderLabel({ isKeyServer: true })).toBe('This node');
    expect(keyLeaderLabel({ isKeyServer: false, keyServerMac: '02:00:00:00:00:01' })).toBe('02:00:00:00:00:01');
    expect(keyLeaderLabel({ isKeyServer: false, keyServerMac: '' })).toBe('—');
  });

  it('titles a group with its ID', () => {
    expect(groupTitle(null)).toBe('—');
    expect(groupTitle({})).toBe('—');
    expect(groupTitle({ name: 'CT', groupId: '37D9' })).toBe('CT · 37D9');
    expect(groupTitle({ name: 'CT', groupId: '' })).toBe('CT');
  });
});

describe('isOutsideGroup', () => {
  it('treats only hosts with no record at all as outside', () => {
    expect(isOutsideGroup(null)).toBe(false);
    expect(isOutsideGroup({ isSelf: true, gossipAgeSeconds: -1 })).toBe(false);
    expect(isOutsideGroup({ gossipAgeSeconds: 0 })).toBe(false);
    expect(isOutsideGroup({ gossipAgeSeconds: 12 })).toBe(false);
    expect(isOutsideGroup({ gossipStale: true, gossipAgeSeconds: -1 })).toBe(false);
    expect(isOutsideGroup({ gossipAgeSeconds: -1 })).toBe(true);
    expect(isOutsideGroup({})).toBe(true);
  });
});
