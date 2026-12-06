// =============================================================================
// useTimeSyncStatus — shared mesh time status polling
// =============================================================================
//
// Polls TimeSyncService.getTimeSyncStatus() through one shared store, so
// several consumers do not duplicate the RPC.

import { useEffect, useState } from 'react';
import { createClient } from '@connectrpc/connect';
import { transport } from '../services/connectClient.js';
import { TimeSyncService } from '../gen/openmanet/timesync/v1/timesync_service_pb.js';
import { createPollStore } from '../services/pollStore.js';

const timeSyncClient = createClient(TimeSyncService, transport);

const store = createPollStore(async () => {
  try {
    const resp = await timeSyncClient.getTimeSyncStatus({});
    return resp.status ?? null;
  } catch {
    // null renders as "NO DATA" instead of crashing the page.
    return null;
  }
});

export function useTimeSyncStatus(intervalMs) {
  const [data, setData] = useState(() => store.getSnapshot());

  useEffect(() => {
    return store.subscribe(intervalMs, setData);
  }, [intervalMs]);

  return data;
}
