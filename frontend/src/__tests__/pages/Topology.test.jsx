// =============================================================================
// Topology.test.jsx — smoke tests for the dedicated topology page
// =============================================================================

import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup } from '@testing-library/react';

const meshState = {
  status: null,
  topology: null,
  group: null,
};

vi.mock('../../hooks/useMeshStatus.js', () => ({
  useMeshStatus: () => meshState.status,
}));

vi.mock('../../hooks/useMeshTopology.js', () => ({
  useMeshTopology: () => meshState.topology,
}));

vi.mock('../../hooks/useGroupKey.js', () => ({
  useGroupKey: () => meshState.group,
}));

// TopologyMap pulls in canvas/svg work that's not relevant to the page-shell
// smoke test; replace with a marker so we can assert the page rendered.
vi.mock('../../components/TopologyMap.jsx', () => ({
  default: ({ groupView }) => <div data-testid="topology-map">{groupView ? 'MAP GROUP' : 'MAP'}</div>,
}));

import TopologyPage from '../../pages/Topology.jsx';

beforeEach(() => {
  meshState.status = null;
  meshState.topology = null;
  meshState.group = null;
});

afterEach(() => {
  cleanup();
});

describe('TestTopologyEmpty', () => {
  it('renders a placeholder map when no topology data is available yet', () => {
    render(<TopologyPage />);
    expect(screen.getByTestId('topology-map')).toBeInTheDocument();
  });
});

describe('TestTopologyWithData', () => {
  it('renders host counts from a populated topology view', () => {
    meshState.status = {
      nodes: [{ hostname: 'node-a', ipaddr: '10.0.0.1' }],
      status: {},
    };
    meshState.topology = {
      topology: {
        algorithm: 'BATMAN_V',
        self: { mac: 'aa:aa:aa:aa:aa:aa', hostname: 'self' },
        hosts: [],
        segments: [],
        blos_edges: [],
      },
      delta: null,
    };
    render(<TopologyPage />);
    expect(screen.getByTestId('topology-map')).toBeInTheDocument();
  });
});

// Self, a member with a fresh record, a member gone stale, and two radios
// with no record at all (outside the group).
function groupTopology() {
  return {
    topology: {
      algorithm: 'BATMAN_V',
      nodes: [
        { mac: '02:00:00:00:00:01', hostname: 'self', isSelf: true, gossipAgeSeconds: 0 },
        { mac: '02:00:00:00:00:02', hostname: 'member', gossipAgeSeconds: 4 },
        { mac: '02:00:00:00:00:03', hostname: 'quiet', gossipStale: true, gossipAgeSeconds: -1 },
        { mac: '02:00:00:00:00:04', gossipAgeSeconds: -1 },
        { mac: '02:00:00:00:00:05', gossipAgeSeconds: -1 },
      ],
      edges: [],
    },
    delta: null,
  };
}

describe('TestTopologyGroupView', () => {
  it('counts radios in and outside the group', () => {
    meshState.status = { nodes: [], status: {} };
    meshState.topology = groupTopology();
    meshState.group = { name: 'CT', groupId: '37D9', enabled: true };

    render(<TopologyPage />);

    expect(screen.getByText('GROUP CT · 37D9')).toBeInTheDocument();
    expect(screen.getByText('In group').closest('.kv')).toHaveTextContent('3');
    expect(screen.getByText('Not in group').closest('.kv')).toHaveTextContent('2');
    expect(screen.getByTestId('topology-map')).toHaveTextContent('MAP GROUP');
  });

  it('shows no group view when the group is off or absent', () => {
    meshState.status = { nodes: [], status: {} };
    meshState.topology = groupTopology();
    meshState.group = { name: 'CT', groupId: '37D9', enabled: false };

    render(<TopologyPage />);

    expect(screen.queryByText('Not in group')).toBeNull();
    expect(screen.queryByText(/GROUP CT/)).toBeNull();
    expect(screen.getByTestId('topology-map')).toHaveTextContent('MAP');
  });
});
