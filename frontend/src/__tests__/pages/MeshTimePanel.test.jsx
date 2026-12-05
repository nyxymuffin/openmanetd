// =============================================================================
// MeshTimePanel.test.jsx — the GPS page's Mesh Time panel
// =============================================================================

import React from 'react';
import { describe, it, expect, afterEach } from 'vitest';
import { render, screen, cleanup } from '@testing-library/react';
import { MeshTimePanel } from '../../pages/GpsStatus.jsx';
import {
  TimeSource,
  TimeSourceSelection,
  TimeSyncRole,
} from '../../gen/openmanet/timesync/v1/timesync_pb.js';

afterEach(() => {
  cleanup();
});

function meshClient(overrides = {}) {
  return {
    enabled: true,
    role: TimeSyncRole.CLIENT,
    pps: false,
    broadcasting: false,
    configError: '',
    ntpdReachable: true,
    synchronized: true,
    source: TimeSource.MESH,
    sourceAddress: '10.41.0.1',
    stratum: 2,
    offset: { seconds: 0n, nanos: -1_286_040 },
    jitter: { seconds: 0n, nanos: 912_000 },
    rootDispersion: { seconds: 0n, nanos: 12_345_000 },
    peers: [
      {
        address: '10.41.0.1',
        referenceId: 'PPS',
        stratum: 1,
        reach: 255,
        offset: { seconds: 0n, nanos: -1_286_040 },
        selection: TimeSourceSelection.SYSTEM_PEER,
        authenticated: true,
      },
    ],
    ...overrides,
  };
}

describe('MeshTimePanel', () => {
  it('shows a synchronized mesh client with its source and peer', () => {
    const { container } = render(<MeshTimePanel status={meshClient()} />);

    expect(screen.getByText('SYNCHRONIZED')).toBeTruthy();
    expect(container.querySelector('.v.ok').textContent).toBe('SYNCHRONIZED');
    expect(screen.getByText('Mesh broadcast · 10.41.0.1')).toBeTruthy();
    expect(screen.getByText('Client')).toBeTruthy();
    // System offset and the peer's offset are the same sample here.
    expect(screen.getAllByText('-1.286 ms')).toHaveLength(2);
    expect(screen.getByText('377')).toBeTruthy();
    expect(screen.getByText('*')).toBeTruthy();
    expect(screen.getByText('yes')).toBeTruthy();
  });

  it('warns in orphan mode instead of calling it synchronized', () => {
    const { container } = render(
      <MeshTimePanel
        status={meshClient({ synchronized: false, source: TimeSource.ORPHAN, sourceAddress: '', stratum: 10, peers: [] })}
      />,
    );

    expect(container.querySelector('.v.warn').textContent).toBe('ORPHAN · MESH ONLY');
    expect(screen.getByText('Orphan mode (no GPS on the mesh)')).toBeTruthy();
    expect(container.querySelector('table')).toBeNull();
  });

  it('names the anchor an orphan node follows, still as a warning', () => {
    const { container } = render(
      <MeshTimePanel
        status={meshClient({ synchronized: false, source: TimeSource.ORPHAN, sourceAddress: '10.41.0.7', stratum: 9 })}
      />,
    );

    expect(container.querySelector('.v.warn').textContent).toBe('ORPHAN · MESH ONLY');
    expect(screen.getByText('Orphan mode · following anchor 10.41.0.7')).toBeTruthy();
  });

  it('shows a GPS node with PPS', () => {
    render(
      <MeshTimePanel
        status={meshClient({
          role: TimeSyncRole.GPS,
          pps: true,
          broadcasting: true,
          source: TimeSource.PPS,
          sourceAddress: '',
          stratum: 1,
          peers: [{ address: '127.127.28.1', referenceId: 'PPS', selection: TimeSourceSelection.PPS_PEER, reach: 255 }],
        })}
      />,
    );

    expect(screen.getByText('GPS node with PPS · broadcasting')).toBeTruthy();
    expect(screen.getByText('GPS PPS (local)')).toBeTruthy();
    expect(screen.getByText('GPS PPS (SHM 1)')).toBeTruthy();
    expect(screen.getByText('o')).toBeTruthy();
  });

  it('reports ntpd not answering and a config error', () => {
    const { container } = render(
      <MeshTimePanel
        status={{ enabled: true, ntpdReachable: false, configError: 'timesync: mesh passphrase is empty', peers: [] }}
      />,
    );

    expect(container.querySelector('.v.crit').textContent).toBe('NTPD NOT ANSWERING');
    expect(container.querySelector('.lat-alert.warn').textContent).toBe('timesync: mesh passphrase is empty');
    expect(container.querySelector('table')).toBeNull();
  });

  it('renders no data and disabled states', () => {
    const { container, rerender } = render(<MeshTimePanel status={null} />);
    expect(container.querySelector('.v.crit').textContent).toBe('NO DATA');

    rerender(<MeshTimePanel status={{ enabled: false, configError: 'stale' }} />);
    expect(screen.getByText('DISABLED')).toBeTruthy();
    expect(container.querySelector('.lat-alert')).toBeNull();
  });
});
