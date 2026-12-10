// =============================================================================
// commsApi.js — Comms service status via ConnectRPC
// =============================================================================
//
// Fetches comms status (active channel, codec, ptime, RTT) from the
// openmanetd ConnectRPC backend. Thin wrapper over CommsService.GetCommsStatus.

import { ConnectError, createClient } from '@connectrpc/connect';
import { transport } from './connectClient.js';
import { CommsService } from '../gen/openmanet/comms/v1/comms_service_pb.js';
import { LinkStatus } from '../gen/openmanet/comms/v1/status_pb.js';

const commsClient = createClient(CommsService, transport);
const UPDATE_TIMEOUT_MS = 10000;

// Fetches comms status. Returns a mapped object on success, or null on error
// (caller is expected to render placeholders when null).
//
// Shape:
//   {
//     activeChannel: number,    // 0 when no channel is active
//     availableChannels: number[],
//     codec: string,            // "IMBE 4.4K" or '' when disabled
//     ptimeMs: number,          // 20 or 0 when disabled
//     rttMs: number,            // 0 when no measurement available
//     callsign: string,
//     secureChannels: { [ch]: '1234' }, // encrypted talk groups → hex key ID
//     channelNames: { [ch]: string },   // names stored on the node
//     radioId: number,                  // this node's P25 radio ID, 0 = unset
//   }
// Maps the encrypted talk groups in TalkGroupState[] to { ch: hex key ID },
// written the way P25 tools show key IDs (4 hex digits).
function secureChannels(states) {
  const out = {};
  for (const s of states ?? []) {
    if (s.encrypted) out[s.talkgroup] = (s.keyId ?? 0).toString(16).toUpperCase().padStart(4, '0');
  }
  return out;
}

export async function fetchCommsStatus() {
  try {
    const resp = await commsClient.getCommsStatus({});
    return {
      activeChannel: resp.activeTalkgroup ?? 0,
      availableChannels: resp.availableTalkgroups ?? [],
      codec: resp.codec ?? '',
      ptimeMs: resp.ptimeMs ?? 0,
      rttMs: resp.roundTripMs ?? 0,
      callsign: resp.callsign ?? '',
      secureChannels: secureChannels(resp.talkgroupStates),
      channelNames: { ...(resp.talkgroupNames ?? {}) },
      radioId: resp.radioId,
    };
  } catch {
    return null;
  }
}

// Fetches the device's hardware mixer state (AudioMixerState message:
// { available, speakerVolume?, micVolume?, agcEnabled?, speakerControl,
// micControl, agcControl }). Returns null on transport error.
export async function fetchAudioMixer() {
  try {
    const resp = await commsClient.getAudioMixer({});
    return resp.state ?? null;
  } catch {
    return null;
  }
}

// Applies a partial device mixer update. fields: { speakerVolume?,
// micVolume?, agcEnabled? } — omit a field to leave it unchanged.
// Returns the resulting state, or null on error.
export async function updateAudioMixer(fields) {
  try {
    const resp = await commsClient.updateAudioMixer(fields);
    return resp.state ?? null;
  } catch {
    return null;
  }
}

// Matches the daemon's default when the response carries no peer timeout.
const DEFAULT_PEER_TIMEOUT_SEC = 10;

function mapLinkConfig(cfg) {
  return {
    noPeersBlock: cfg?.noPeersBlockEnabled === true,
    restoredTone: cfg?.restoredToneEnabled === true,
    restoredAfterSec: Number(cfg?.restoredAfter?.seconds ?? 0n),
  };
}

function mapLinkStatus(status) {
  if (status === LinkStatus.CONNECTED) return 'connected';
  if (status === LinkStatus.ISOLATED) return 'isolated';
  return 'unknown';
}

// Fetches the mesh link alert settings plus live link state. Returns
//   { noPeersBlock, restoredTone, restoredAfterSec, alertsSuppressed,
//     peerTimeoutSec (10 when absent),
//     link: { status: 'unknown'|'connected'|'isolated', reachableNodes,
//             isolatedSinceMs: number|null, isolatedForSec: number|null,
//             lastOutageSec: number|null } }
// or null on error. isolatedSinceMs is the device's wall clock; show elapsed
// isolation from isolatedForSec (device monotonic clock), never by
// subtracting isolatedSinceMs from the browser's clock.
export async function fetchLinkAlerts() {
  try {
    const resp = await commsClient.getLinkAlertsConfig({});
    const link = resp.link;
    return {
      ...mapLinkConfig(resp.config),
      alertsSuppressed: resp.alertsSuppressed === true,
      peerTimeoutSec: resp.peerTimeout ? Number(resp.peerTimeout.seconds) : DEFAULT_PEER_TIMEOUT_SEC,
      link: {
        status: mapLinkStatus(link?.status),
        reachableNodes: link?.reachableNodes ?? 0,
        isolatedSinceMs: link?.isolatedSince ? Number(link.isolatedSince.seconds) * 1000 : null,
        isolatedForSec: link?.isolatedFor ? Number(link.isolatedFor.seconds) : null,
        lastOutageSec: link?.lastOutage ? Number(link.lastOutage.seconds) : null,
      },
    };
  } catch {
    return null;
  }
}

// Applies a partial link alert update: { noPeersBlock?, restoredTone?,
// restoredAfterSec? }. Omitted fields are left unchanged. Returns the
// resulting config fields, or null on error.
export async function updateLinkAlerts(fields) {
  const req = {};
  if (fields.noPeersBlock !== undefined) req.noPeersBlockEnabled = fields.noPeersBlock;
  if (fields.restoredTone !== undefined) req.restoredToneEnabled = fields.restoredTone;
  if (fields.restoredAfterSec !== undefined) {
    req.restoredAfter = { seconds: BigInt(fields.restoredAfterSec) };
  }
  try {
    // A write that never answers would hold that setting's queue for good.
    const resp = await commsClient.updateLinkAlertsConfig(req, { timeoutMs: UPDATE_TIMEOUT_MS });
    return mapLinkConfig(resp.config);
  } catch {
    return null;
  }
}

// Key container unlock runs PBKDF2 (100,000 rounds of SHA-512) on the
// device, which takes several seconds on MIPS routers.
const IMPORT_TIMEOUT_MS = 60000;

// errorText turns a failed RPC into a one-line message for the operator.
function errorText(err) {
  return err instanceof ConnectError ? err.rawMessage : 'request failed';
}

// Maps P25Config onto
//   { radioId, keyFile, keyFilePresent,
//     encryptedTalkGroups: { [tg]: keyId }, keyIds: number[] (sorted),
//     fne: { enable, address, peerId, identity, passwordSet, presharedKeySet,
//            talkGroups: [{ tg, tgid }] sorted by tg } }.
// Secrets are never returned, only whether they are set.
function mapP25Config(c) {
  const fne = c?.fne;
  const talkGroups = Object.entries(fne?.talkGroups ?? {})
    .map(([tg, tgid]) => ({ tg: Number(tg), tgid: Number(tgid) }))
    .sort((a, b) => a.tg - b.tg);
  return {
    radioId: c?.radioId ?? 0,
    keyFile: c?.keyFile ?? '',
    keyFilePresent: c?.keyFilePresent === true,
    encryptedTalkGroups: Object.fromEntries(
      Object.entries(c?.encryptedTalkGroups ?? {}).map(([tg, kid]) => [Number(tg), Number(kid)]),
    ),
    keyIds: [...(c?.keyIds ?? [])].map(Number),
    fne: {
      enable: fne?.enable === true,
      address: fne?.address ?? '',
      peerId: fne?.peerId ?? 0,
      identity: fne?.identity ?? '',
      passwordSet: fne?.passwordSet === true,
      presharedKeySet: fne?.presharedKeySet === true,
      talkGroups,
    },
  };
}

// Reads the radio ID and FNE gateway settings, or null on error.
export async function fetchP25Config() {
  try {
    const resp = await commsClient.getP25Config({});
    return mapP25Config(resp.config);
  } catch {
    return null;
  }
}

// Saves { radioId?, fne?, fnePassword?, fnePresharedKey?,
// encryptedTalkGroups? }. fne has the mapP25Config shape (secret flags
// ignored); fnePassword and fnePresharedKey (Uint8Array) are sent only when
// given, and empty clears them. encryptedTalkGroups ({ [tg]: keyId })
// replaces the whole map. Returns { config } or { error }.
export async function updateP25Config({ radioId, fne, fnePassword, fnePresharedKey, encryptedTalkGroups }) {
  const req = {};
  if (radioId !== undefined) req.radioId = radioId;
  if (fne !== undefined) {
    req.fne = {
      enable: fne.enable,
      address: fne.address,
      peerId: fne.peerId,
      identity: fne.identity,
      talkGroups: Object.fromEntries(fne.talkGroups.map(({ tg, tgid }) => [tg, tgid])),
    };
  }
  if (fnePassword !== undefined) req.fnePassword = fnePassword;
  if (fnePresharedKey !== undefined) req.fnePresharedKey = fnePresharedKey;
  if (encryptedTalkGroups !== undefined) req.encryptedTalkGroups = { keyIds: encryptedTalkGroups };
  try {
    const resp = await commsClient.updateP25Config(req, { timeoutMs: UPDATE_TIMEOUT_MS });
    return { config: mapP25Config(resp.config) };
  } catch (err) {
    return { error: errorText(err) };
  }
}

// Unlocks a .ekc key container (Uint8Array) on the device and replaces its
// talk group keys. Returns { keyIds: number[], skipped } or { error }.
export async function importKeyContainer(container, password) {
  try {
    const resp = await commsClient.importKeyContainer({ container, password }, { timeoutMs: IMPORT_TIMEOUT_MS });
    return { keyIds: resp.keyIds.map(Number), skipped: resp.skipped };
  } catch (err) {
    return { error: errorText(err) };
  }
}

// Names a talk group on the node (empty clears it). Returns
// { names: { [ch]: string } } or { error }.
export async function setTalkGroupName(ch, name) {
  try {
    const resp = await commsClient.setTalkGroupName({ talkgroup: ch, name }, { timeoutMs: UPDATE_TIMEOUT_MS });
    return { names: { ...resp.talkgroupNames } };
  } catch (err) {
    return { error: errorText(err) };
  }
}
