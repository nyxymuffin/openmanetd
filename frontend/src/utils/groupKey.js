// =============================================================================
// groupKey.js — decode a "share group key" QR payload, plus display helpers
// =============================================================================
//
// The QR text is "OPENMANETGK2:" + base64url(GroupKeyPayload). It carries a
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

export const GROUP_KEY_PREFIX = 'OPENMANETGK2:';
const GROUP_KEY_VERSION = 2;
const VERSION_MARKER = /^OPENMANETGK(\d+):/;

export class GroupKeyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'GroupKeyError';
    this.code = code;
  }
}

export const GROUP_KEY_ERROR_MESSAGES = {
  'not-group-key':       'This QR code is not an OpenMANET group key.',
  'old-version':         'This code is from an older build with numbered groups. Share the group again from an updated radio.',
  'unsupported-version': 'This group key is from a newer OpenMANET build. Update this node first.',
  'corrupt':             'Group key unreadable. Retake the photo or paste the code text.',
};

function fail(code) {
  return new GroupKeyError(code, GROUP_KEY_ERROR_MESSAGES[code]);
}

function markerError(text) {
  const m = VERSION_MARKER.exec(text);
  if (!m) return fail('not-group-key');
  return fail(Number(m[1]) < GROUP_KEY_VERSION ? 'old-version' : 'unsupported-version');
}

// decodeGroupKeyText parses QR text into a GroupKeyPayload message.
export function decodeGroupKeyText(text) {
  const trimmed = (text ?? '').trim();
  if (!trimmed.startsWith(GROUP_KEY_PREFIX)) throw markerError(trimmed);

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

// isOutsideGroup reports whether a topology host is outside this node's
// group. A grouped node's alfred runs inside the group, so only members
// publish records it can see; a batman originator with no record at all
// (not even a stale one) is a radio on the shared mesh that is not in the
// group. A member that has just joined reads as outside for up to one
// publish interval (15 s). Self is always in.
export function isOutsideGroup(host) {
  if (!host || host.isSelf) return false;
  if (host.gossipStale) return false;
  return !(Number.isFinite(host.gossipAgeSeconds) && host.gossipAgeSeconds >= 0);
}

// groupTitle is the group's name with its short ID, e.g. "CT · 37D9".
export function groupTitle(group) {
  if (!group?.name) return '—';
  return group.groupId ? `${group.name} · ${group.groupId}` : group.name;
}
