// =============================================================================
// useGroupKey — this node's MACsec group, polled while the tab is visible
// =============================================================================
//
// Returns the group (GroupKey message, no secret) or null when the node is
// in no group, has no group keying, or the call fails. Pages that only need
// to know "is this node in a group" use it; the Group settings page keeps its
// own polling because it also reports errors.

import { useCallback, useState } from 'react';
import { getGroupKey } from '../services/groupKeyApi.js';
import { useVisibleInterval } from './useVisibleInterval.js';

export function useGroupKey(intervalMs) {
  const [group, setGroup] = useState(null);

  const refresh = useCallback(async () => {
    try {
      const res = await getGroupKey();
      setGroup(res.group ?? null);
    } catch {
      setGroup(null);
    }
  }, []);

  useVisibleInterval(refresh, intervalMs);

  return group;
}
