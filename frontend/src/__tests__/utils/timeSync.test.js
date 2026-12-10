// =============================================================================
// timeSync.test.js — Mesh Time display helpers
// =============================================================================

import { describe, it, expect } from 'vitest';
import {
  describeRole,
  describeSource,
  isInternetSource,
  describeSync,
  durationToMs,
  formatMs,
  peerName,
  reachOctal,
  selectionTally,
} from '../../utils/timeSync.js';
import {
  TimeSource,
  TimeSourceSelection,
  TimeSyncRole,
} from '../../gen/openmanet/timesync/v1/timesync_pb.js';

describe('DurationToMs', () => {
  it('returns null for a missing duration', () => {
    expect(durationToMs(null)).toBeNull();
    expect(durationToMs(undefined)).toBeNull();
  });

  it('converts seconds and nanos', () => {
    expect(durationToMs({ seconds: 0n, nanos: 1_500_000 })).toBe(1.5);
    expect(durationToMs({ seconds: 2n, nanos: 0 })).toBe(2000);
    expect(durationToMs({ seconds: 0n, nanos: -1_286_040 })).toBeCloseTo(-1.28604, 6);
    expect(durationToMs({})).toBe(0);
  });
});

describe('FormatMs', () => {
  it('formats by magnitude', () => {
    expect(formatMs(null)).toBe('—');
    expect(formatMs(Number.NaN)).toBe('—');
    expect(formatMs(0)).toBe('0.000 ms');
    expect(formatMs(-1.28604)).toBe('-1.286 ms');
    expect(formatMs(21.12)).toBe('21.1 ms');
    expect(formatMs(68019.81)).toBe('68.02 s');
  });
});

describe('SelectionTally', () => {
  it('maps every ntpd verdict to its ntpq character', () => {
    expect(selectionTally(TimeSourceSelection.REJECT)).toBe(' ');
    expect(selectionTally(TimeSourceSelection.FALSETICK)).toBe('x');
    expect(selectionTally(TimeSourceSelection.EXCESS)).toBe('.');
    expect(selectionTally(TimeSourceSelection.OUTLIER)).toBe('-');
    expect(selectionTally(TimeSourceSelection.CANDIDATE)).toBe('+');
    expect(selectionTally(TimeSourceSelection.BACKUP)).toBe('#');
    expect(selectionTally(TimeSourceSelection.SYSTEM_PEER)).toBe('*');
    expect(selectionTally(TimeSourceSelection.PPS_PEER)).toBe('o');
    expect(selectionTally(TimeSourceSelection.UNSPECIFIED)).toBe('?');
  });
});

describe('ReachAndNames', () => {
  it('shows reach in octal like ntpq', () => {
    expect(reachOctal(255)).toBe('377');
    expect(reachOctal(0)).toBe('0');
    expect(reachOctal(undefined)).toBe('0');
  });

  it('names the gpsd refclocks', () => {
    expect(peerName('127.127.28.1')).toBe('GPS PPS (SHM 1)');
    expect(peerName('127.127.28.0')).toBe('GPS NMEA (SHM 0)');
    expect(peerName('10.41.0.1')).toBe('10.41.0.1');
    expect(peerName(undefined)).toBe('—');
  });
});

describe('DescribeSync', () => {
  const base = { enabled: true, ntpdReachable: true, synchronized: true, source: TimeSource.MESH };

  it.each([
    ['no data', null, 'crit', 'NO DATA'],
    ['disabled', { enabled: false }, '', 'DISABLED'],
    ['ntpd down', { ...base, ntpdReachable: false }, 'crit', 'NTPD NOT ANSWERING'],
    ['orphan', { ...base, synchronized: false, source: TimeSource.ORPHAN }, 'warn', 'ORPHAN · MESH ONLY'],
    ['synced', base, 'ok', 'SYNCHRONIZED'],
    ['unsynced', { ...base, synchronized: false, source: TimeSource.NONE }, 'crit', 'NOT SYNCHRONIZED'],
  ])('%s', (_name, status, cls, label) => {
    expect(describeSync(status)).toEqual({ cls, label });
  });
});

describe('DescribeSource', () => {
  const s = (source, extra = {}) => ({ ntpdReachable: true, source, ...extra });

  it('names each source', () => {
    expect(describeSource(null)).toBe('—');
    expect(describeSource({ ntpdReachable: false, source: TimeSource.PPS })).toBe('—');
    expect(describeSource(s(TimeSource.PPS))).toBe('GPS PPS (local)');
    expect(describeSource(s(TimeSource.GPS))).toBe('GPS NMEA (local)');
    expect(describeSource(s(TimeSource.MESH, { sourceAddress: '10.41.0.1' }))).toBe('Mesh broadcast · 10.41.0.1');
    expect(describeSource(s(TimeSource.MESH))).toBe('Mesh broadcast');
    expect(describeSource(s(TimeSource.ORPHAN))).toBe('Orphan mode (no GPS on the mesh)');
    expect(describeSource(s(TimeSource.ORPHAN, { sourceAddress: '10.41.0.7' }))).toBe(
      'Orphan mode · following anchor 10.41.0.7',
    );
    expect(describeSource(s(TimeSource.NONE))).toBe('Waiting for a source');
    expect(describeSource(s(TimeSource.UNSPECIFIED))).toBe('—');
  });

  it('tells a gateway on internet time from a mesh broadcast', () => {
    const internet = { address: '192.0.2.10', authenticated: false };
    const mesh = { address: '10.41.0.1', authenticated: true };

    expect(
      describeSource(s(TimeSource.MESH, { sourceAddress: '192.0.2.10', peers: [mesh, internet] })),
    ).toBe('Internet NTP · 192.0.2.10');
    expect(describeSource(s(TimeSource.MESH, { sourceAddress: '10.41.0.1', peers: [mesh, internet] }))).toBe(
      'Mesh broadcast · 10.41.0.1',
    );
    expect(describeSource(s(TimeSource.MESH, { sourceAddress: '10.41.0.1', peers: [] }))).toBe(
      'Mesh broadcast · 10.41.0.1',
    );
  });
});

describe('IsInternetSource', () => {
  const internet = { address: '192.0.2.10', authenticated: false };

  it.each([
    ['null', null, false],
    ['empty', {}, false],
    ['orphan', { source: TimeSource.ORPHAN, sourceAddress: '192.0.2.10', peers: [internet] }, false],
    ['mesh without address', { source: TimeSource.MESH, peers: [internet] }, false],
    ['mesh, peer missing', { source: TimeSource.MESH, sourceAddress: '192.0.2.10' }, false],
    ['unauthenticated system peer', { source: TimeSource.MESH, sourceAddress: '192.0.2.10', peers: [internet] }, true],
  ])('%s', (_name, status, want) => {
    expect(isInternetSource(status)).toBe(want);
  });
});

describe('DescribeRole', () => {
  it('names each role', () => {
    expect(describeRole(null)).toBe('—');
    expect(describeRole({ enabled: false })).toBe('—');
    expect(describeRole({ enabled: true, role: TimeSyncRole.GPS, pps: true, broadcasting: true })).toBe(
      'GPS node with PPS · broadcasting',
    );
    expect(describeRole({ enabled: true, role: TimeSyncRole.GPS })).toBe('GPS node');
    expect(describeRole({ enabled: true, role: TimeSyncRole.CLIENT })).toBe('Client');
    expect(describeRole({ enabled: true, role: TimeSyncRole.CLIENT, broadcasting: true })).toBe('Client · broadcasting');
    expect(
      describeRole({
        enabled: true,
        role: TimeSyncRole.CLIENT,
        broadcasting: true,
        source: TimeSource.MESH,
        sourceAddress: '192.0.2.10',
        peers: [{ address: '192.0.2.10', authenticated: false }],
      }),
    ).toBe('Gateway · broadcasting');
    expect(describeRole({ enabled: true, role: TimeSyncRole.UNSPECIFIED })).toBe('Starting');
  });
});
