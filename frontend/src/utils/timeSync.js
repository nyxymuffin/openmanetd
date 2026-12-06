// =============================================================================
// timeSync.js — display helpers for TimeSyncService status
// =============================================================================
//
// Pure functions: turn a TimeSyncStatus message into labels and status
// classes for the Mesh Time panel. Orphan mode is a warning, never "ok":
// orphan nodes agree with each other, not necessarily with real time.

import { TimeSource, TimeSourceSelection, TimeSyncRole } from '../gen/openmanet/timesync/v1/timesync_pb.js';

// Tally characters ntpq prints in front of each association.
const TALLY = {
  [TimeSourceSelection.REJECT]: ' ',
  [TimeSourceSelection.FALSETICK]: 'x',
  [TimeSourceSelection.EXCESS]: '.',
  [TimeSourceSelection.OUTLIER]: '-',
  [TimeSourceSelection.CANDIDATE]: '+',
  [TimeSourceSelection.BACKUP]: '#',
  [TimeSourceSelection.SYSTEM_PEER]: '*',
  [TimeSourceSelection.PPS_PEER]: 'o',
};

const REFCLOCK_NAMES = {
  '127.127.28.0': 'GPS NMEA (SHM 0)',
  '127.127.28.1': 'GPS PPS (SHM 1)',
};

// durationToMs converts a protobuf Duration ({ seconds: bigint, nanos }) to
// milliseconds; null when absent.
export function durationToMs(d) {
  if (!d) return null;
  return Number(d.seconds ?? 0n) * 1000 + (d.nanos ?? 0) / 1e6;
}

// formatMs renders milliseconds with precision that suits the size.
export function formatMs(ms) {
  if (ms == null || Number.isNaN(ms)) return '—';
  const abs = Math.abs(ms);
  if (abs >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  if (abs >= 10) return `${ms.toFixed(1)} ms`;
  return `${ms.toFixed(3)} ms`;
}

export function selectionTally(selection) {
  return TALLY[selection] ?? '?';
}

// reachOctal shows the reach register the way ntpq does (377 = last 8 polls answered).
export function reachOctal(reach) {
  return (reach ?? 0).toString(8);
}

export function peerName(address) {
  return REFCLOCK_NAMES[address] ?? address ?? '—';
}

// describeSync returns { cls, label } for the sync state row.
export function describeSync(status) {
  if (!status) return { cls: 'crit', label: 'NO DATA' };
  if (!status.enabled) return { cls: '', label: 'DISABLED' };
  if (!status.ntpdReachable) return { cls: 'crit', label: 'NTPD NOT ANSWERING' };
  if (status.source === TimeSource.ORPHAN) return { cls: 'warn', label: 'ORPHAN · MESH ONLY' };
  if (status.synchronized) return { cls: 'ok', label: 'SYNCHRONIZED' };
  return { cls: 'crit', label: 'NOT SYNCHRONIZED' };
}

// isInternetSource is true on a gateway following an internet NTP server:
// the status API reports it as a mesh source, but mesh broadcasts are always
// authenticated and internet NTP never is.
export function isInternetSource(status) {
  if (status?.source !== TimeSource.MESH || !status.sourceAddress) return false;
  const peer = status.peers?.find((p) => p.address === status.sourceAddress);
  return peer ? !peer.authenticated : false;
}

// describeSource names where the time comes from.
export function describeSource(status) {
  if (!status?.ntpdReachable) return '—';
  switch (status.source) {
    case TimeSource.PPS:
      return 'GPS PPS (local)';
    case TimeSource.GPS:
      return 'GPS NMEA (local)';
    case TimeSource.MESH:
      if (isInternetSource(status)) return `Internet NTP · ${status.sourceAddress}`;
      return status.sourceAddress ? `Mesh broadcast · ${status.sourceAddress}` : 'Mesh broadcast';
    case TimeSource.ORPHAN:
      return status.sourceAddress
        ? `Orphan mode · following anchor ${status.sourceAddress}`
        : 'Orphan mode (no GPS on the mesh)';
    case TimeSource.NONE:
      return 'Waiting for a source';
    default:
      return '—';
  }
}

// describeRole names the node's part in mesh time.
export function describeRole(status) {
  if (!status?.enabled) return '—';
  const broadcasting = status.broadcasting ? ' · broadcasting' : '';
  switch (status.role) {
    case TimeSyncRole.GPS:
      return `GPS node${status.pps ? ' with PPS' : ''}${broadcasting}`;
    case TimeSyncRole.CLIENT:
      return `${isInternetSource(status) ? 'Gateway' : 'Client'}${broadcasting}`;
    default:
      return 'Starting';
  }
}
