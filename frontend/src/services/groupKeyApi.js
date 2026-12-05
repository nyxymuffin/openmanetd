// =============================================================================
// groupKeyApi.js — GroupKeyService client (MACsec group keys)
// =============================================================================
//
// exportGroupKey is the only call that returns key material. Callers keep
// its response in component state only and drop it when the share panel
// closes.

import { createClient } from '@connectrpc/connect';
import { transport } from './connectClient.js';
import { GroupKeyService } from '../gen/openmanet/group_key/v1/group_key_service_pb.js';

const client = createClient(GroupKeyService, transport);

// listGroupKeys returns { groups } with live status and no secrets.
export function listGroupKeys() {
  return client.listGroupKeys({});
}

// generateGroupKey request: { name, groupNumber, cipherSuite, enable }.
export function generateGroupKey(request) {
  return client.generateGroupKey(request);
}

// exportGroupKey returns { payload, payloadText, svg } for one group.
export function exportGroupKey(groupNumber) {
  return client.exportGroupKey({ groupNumber });
}

// applyGroupKey request: { payload, enable, replaceExisting }.
export function applyGroupKey(request) {
  return client.applyGroupKey(request);
}

export function setGroupKeyEnabled(groupNumber, enabled) {
  return client.setGroupKeyEnabled({ groupNumber, enabled });
}

export function deleteGroupKey(groupNumber) {
  return client.deleteGroupKey({ groupNumber });
}
