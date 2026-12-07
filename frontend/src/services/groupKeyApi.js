// =============================================================================
// groupKeyApi.js — GroupKeyService client (MACsec group key)
// =============================================================================
//
// A node holds at most one group. exportGroupKey is the only call that
// returns key material. Callers keep its response in component state only
// and drop it when the share panel closes.

import { createClient } from '@connectrpc/connect';
import { transport } from './connectClient.js';
import { GroupKeyService } from '../gen/openmanet/group_key/v1/group_key_service_pb.js';

const client = createClient(GroupKeyService, transport);

// getGroupKey returns { group } with live status and no secret; group is
// undefined when this node is in no group.
export function getGroupKey() {
  return client.getGroupKey({});
}

// generateGroupKey request: { name, cipherSuite, enable, replaceExisting }.
export function generateGroupKey(request) {
  return client.generateGroupKey(request);
}

// exportGroupKey returns { payload, payloadText, svg } for the group.
export function exportGroupKey() {
  return client.exportGroupKey({});
}

// applyGroupKey request: { payload, enable, replaceExisting }.
export function applyGroupKey(request) {
  return client.applyGroupKey(request);
}

export function setGroupKeyEnabled(enabled) {
  return client.setGroupKeyEnabled({ enabled });
}

export function deleteGroupKey() {
  return client.deleteGroupKey({});
}
