// =============================================================================
// groupKey.js — decode a "share group key" QR payload, plus display helpers
// =============================================================================
//
// The QR text is "OPENMANETGK1:" + base64url(GroupKeyPayload). It carries a
// MACsec CAK, so decoding happens on the phone and the result goes straight
// to ApplyGroupKey; nothing here logs or stores it. The node re-validates
// every field on apply.

import { fromBinary } from '@bufbuild/protobuf';
import { base64Decode } from '@bufbuild/protobuf/wire';
import {
  GroupKeyPayloadSchema,
  GroupKeyState,
  MacsecCipherSuite,
} from '../gen/openmanet/group_key/v1/group_key_pb.js';

export const GROUP_KEY_PREFIX = 'OPENMANETGK1:';
const VERSION_MARKER = /^OPENMANETGK\d+:/;

// MAX_GROUPS mirrors the proto's group_number bound (1-8).
export const MAX_GROUPS = 8;

export class GroupKeyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'GroupKeyError';
    this.code = code;
  }
}

export const GROUP_KEY_ERROR_MESSAGES = {
  'not-group-key':       'This QR code is not an OpenMANET group key.',
  'unsupported-version': 'This group key is from a newer OpenMANET build. Update this node first.',
  'corrupt':             'Group key unreadable. Retake the photo or paste the code text.',
};

function fail(code) {
  return new GroupKeyError(code, GROUP_KEY_ERROR_MESSAGES[code]);
}

// decodeGroupKeyText parses QR text into a GroupKeyPayload message.
export function decodeGroupKeyText(text) {
  const trimmed = (text ?? '').trim();
  if (!trimmed.startsWith(GROUP_KEY_PREFIX)) {
    throw fail(VERSION_MARKER.test(trimmed) ? 'unsupported-version' : 'not-group-key');
  }

  const body = trimmed.slice(GROUP_KEY_PREFIX.length);
  if (!body) throw fail('corrupt');

  let bytes;
  try {
    bytes = base64Decode(body);
  } catch {
    throw fail('corrupt');
  }

  let payload;
  try {
    payload = fromBinary(GroupKeyPayloadSchema, bytes);
  } catch {
    throw fail('corrupt');
  }

  if (!payload.group) throw fail('corrupt');
  return payload;
}

// freeGroupNumbers lists the group numbers (1-8) not used by groups.
export function freeGroupNumbers(groups) {
  const used = new Set((groups ?? []).map(g => g.groupNumber));
  const free = [];
  for (let n = 1; n <= MAX_GROUPS; n++) {
    if (!used.has(n)) free.push(n);
  }
  return free;
}

const CIPHER_LABELS = {
  [MacsecCipherSuite.GCM_AES_128]: 'GCM-AES-128',
  [MacsecCipherSuite.GCM_AES_256]: 'GCM-AES-256',
};

export function cipherLabel(suite) {
  return CIPHER_LABELS[suite] ?? '—';
}

// stateInfo maps a GroupKeyState to a label and a Lattice status tone.
// Colour is never the only signal: every tone comes with its label.
const STATES = {
  [GroupKeyState.DISABLED]: { label: 'Disabled', tone: 'muted' },
  [GroupKeyState.STARTING]: { label: 'Starting', tone: 'warn' },
  [GroupKeyState.NO_PEERS]: { label: 'No peers', tone: 'warn' },
  [GroupKeyState.SECURED]:  { label: 'Secured', tone: 'ok' },
  [GroupKeyState.FAILED]:   { label: 'Failed', tone: 'crit' },
};

export function stateInfo(state) {
  return STATES[state] ?? { label: 'Unknown', tone: 'muted' };
}

// keyLeaderLabel names the member elected (MKA key server) to hand out the
// group's data key. No member is fixed in the role.
export function keyLeaderLabel(status) {
  if (!status) return '—';
  if (status.isKeyServer) return 'This node';
  return status.keyServerMac || '—';
}
