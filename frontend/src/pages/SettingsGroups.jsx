// =============================================================================
// SettingsGroups.jsx — MACsec group keys: list, create, share, import
// =============================================================================
//
// Each group is a MACsec key shared by its members over the mesh; members
// elect a key leader (the MKA key server) among themselves. Status polls
// every 5 s while the tab is visible. Showing a key is the only action that
// fetches key material: it sits behind a confirm, and the response lives in
// state only until the share panel closes.

import { useCallback, useEffect, useMemo, useState } from 'react';
import { Code, ConnectError } from '@connectrpc/connect';
import LatSelect from '../components/LatSelect.jsx';
import QrScanInput from '../components/QrScanInput.jsx';
import { useVisibleInterval } from '../hooks/useVisibleInterval.js';
import {
  applyGroupKey,
  deleteGroupKey,
  exportGroupKey,
  generateGroupKey,
  listGroupKeys,
  setGroupKeyEnabled,
} from '../services/groupKeyApi.js';
import {
  cipherLabel,
  decodeGroupKeyText,
  freeGroupNumbers,
  GROUP_KEY_PREFIX,
  keyLeaderLabel,
  stateInfo,
} from '../utils/groupKey.js';
import { MacsecCipherSuite } from '../gen/openmanet/group_key/v1/group_key_pb.js';
import './Settings.css';
import './SettingsGroups.css';

const POLL_MS = 5000;

// A shown key closes by itself so it does not stay on screen or in memory.
const SHARE_TIMEOUT_MS = 2 * 60 * 1000;

const CIPHER_OPTIONS = [
  { value: MacsecCipherSuite.UNSPECIFIED, label: 'Node default' },
  { value: MacsecCipherSuite.GCM_AES_128, label: 'GCM-AES-128' },
  { value: MacsecCipherSuite.GCM_AES_256, label: 'GCM-AES-256' },
];

// errorText prefers the server's own message over the code prefix.
function errorText(err) {
  if (err instanceof ConnectError) return err.rawMessage || err.message;
  return err?.message ?? String(err);
}

function Toggle({ on, onClick, disabled, labelOn = 'Enabled', labelOff = 'Disabled', ariaLabel }) {
  return (
    <button
      type="button"
      className={`lat-toggle${on ? ' on' : ''}`}
      aria-pressed={on}
      aria-label={ariaLabel}
      onClick={onClick}
      disabled={disabled}
    >
      <span className="track"><span className="thumb"></span></span>
      <span className="label">{on ? labelOn : labelOff}</span>
    </button>
  );
}

function GroupRow({ group, busy, onToggle, onAsk }) {
  const st = stateInfo(group.status?.state);
  const peers = group.status?.peerCount ?? 0;
  const detail = group.status?.detail;
  const toggleLabel = `${group.enabled ? 'Disable' : 'Enable'} group ${group.groupNumber}`;

  return (
    <tr>
      <td>{group.groupNumber}</td>
      <td>{group.name}</td>
      <td>
        <span className={`lat-chip ${st.tone}`}><span className="dot"></span>{st.label}</span>
        {detail && <div className="groups-detail">{detail}</div>}
      </td>
      <td>{peers}</td>
      <td>{keyLeaderLabel(group.status)}</td>
      <td className="groups-fp">{group.keyFingerprint || '—'}</td>
      <td>{cipherLabel(group.cipherSuite)}</td>
      <td>
        <div className="groups-actions groups-row-actions">
          <Toggle on={group.enabled} disabled={busy} onClick={() => onToggle(group)} ariaLabel={toggleLabel} />
          <button type="button" className="lat-btn ghost" disabled={busy} onClick={() => onAsk('share', group)}>
            Show key
          </button>
          <button type="button" className="lat-btn danger" disabled={busy} onClick={() => onAsk('delete', group)}>
            Delete
          </button>
        </div>
      </td>
    </tr>
  );
}

// ConfirmBar sits above the table, not in it, so its warning stays in view
// on a phone even when the table is scrolled sideways to reach the buttons.
function ConfirmBar({ ask, onConfirm, onCancel }) {
  const sharing = ask.kind === 'share';
  const name = ask.group.name;
  const text = sharing
    ? `Show the key for ${name}? Anyone who sees the code can join this group.`
    : `Delete ${name}? This erases its key from this node and stops the group.`;
  const buttonClass = sharing ? 'lat-btn primary' : 'lat-btn danger solid';
  const buttonLabel = sharing ? 'Show key' : 'Delete';

  return (
    <div className="lat-alert warn groups-confirm" role="alertdialog" aria-label={text}>
      <span>{text}</span>
      <span className="groups-actions">
        <button type="button" className={buttonClass} onClick={onConfirm}>{buttonLabel}</button>
        <button type="button" className="lat-btn ghost" onClick={onCancel}>Cancel</button>
      </span>
    </div>
  );
}

function SharePanel({ shared, onClose }) {
  const [showText, setShowText] = useState(false);
  const group = shared.payload.group;

  return (
    <div className="lat-panel groups-share">
      <div className="panel-head">
        <h3>Share Group {group.groupNumber}</h3>
        <div className="actions"><button type="button" onClick={onClose}>hide</button></div>
      </div>
      <div className="groups-share-grid">
        {/* The SVG is this node's own authenticated API output, not user content. */}
        <div className="lat-qr" dangerouslySetInnerHTML={{ __html: shared.svg }} />
        <div>
          <div className="kv"><span className="k">Group</span><span className="v accent">{group.name}</span></div>
          <div className="kv"><span className="k">Number</span><span className="v">{group.groupNumber}</span></div>
          <div className="kv"><span className="k">Cipher</span><span className="v">{cipherLabel(group.cipherSuite)}</span></div>
          <div className="kv"><span className="k">Source</span><span className="v">{shared.payload.sourceHostname || '—'}</span></div>
          <div className="lat-alert warn">This code is the group key. Close this panel when the other radio has scanned it; it closes by itself after 2 minutes.</div>
          <button type="button" className="lat-btn ghost" onClick={() => setShowText(s => !s)}>
            {showText ? 'Hide code text' : 'Show code text'}
          </button>
          {showText && (
            <div className="lat-field">
              <label htmlFor="group-key-text">Code text</label>
              <textarea id="group-key-text" className="lat-textarea" rows={3} readOnly value={shared.payloadText} spellCheck={false} />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function NewGroupPanel({ free, onCreated }) {
  const [name, setName] = useState('');
  const [number, setNumber] = useState(null);
  const [cipher, setCipher] = useState(MacsecCipherSuite.UNSPECIFIED);
  const [enable, setEnable] = useState(true);
  const [status, setStatus] = useState({ busy: false, error: null });

  const chosen = number ?? free[0] ?? null;
  const numberOptions = useMemo(() => free.map(n => ({ value: n, label: String(n) })), [free]);
  const trimmed = name.trim();
  const canCreate = trimmed !== '' && chosen !== null && !status.busy;

  const create = async () => {
    setStatus({ busy: true, error: null });
    try {
      await generateGroupKey({ name: trimmed, groupNumber: chosen, cipherSuite: cipher, enable });
      setName('');
      setNumber(null);
      setStatus({ busy: false, error: null });
      onCreated(`Created ${trimmed} as group ${chosen}.`);
    } catch (err) {
      setStatus({ busy: false, error: errorText(err) });
    }
  };

  return (
    <div className="lat-panel">
      <div className="panel-head"><h3>New Group</h3></div>
      {free.length === 0 ? (
        <div className="lat-empty">All 8 group numbers are in use.</div>
      ) : (
        <div className="groups-form">
          <div className="lat-field">
            <label htmlFor="group-name">Name</label>
            <input
              id="group-name"
              className="lat-input"
              value={name}
              maxLength={32}
              onChange={e => setName(e.target.value)}
              autoComplete="off"
            />
          </div>
          <div className="lat-field">
            <label>Group number</label>
            <LatSelect ariaLabel="Group number" value={chosen} onChange={setNumber} options={numberOptions} />
          </div>
          <div className="lat-field">
            <label>Cipher</label>
            <LatSelect ariaLabel="Cipher" value={cipher} onChange={setCipher} options={CIPHER_OPTIONS} />
          </div>
          <div className="lat-field">
            <label>Start now</label>
            <Toggle on={enable} onClick={() => setEnable(e => !e)} labelOn="Yes" labelOff="No" ariaLabel="Start now" />
          </div>
          <button type="button" className="lat-btn primary groups-primary" onClick={create} disabled={!canCreate}>
            {status.busy ? 'Creating…' : 'Create group'}
          </button>
          {status.error && <div className="lat-alert crit">{status.error}</div>}
        </div>
      )}
    </div>
  );
}

function ImportPanel({ onApplied }) {
  const [pending, setPending] = useState(null);
  const [enable, setEnable] = useState(true);
  const [status, setStatus] = useState({ busy: false, error: null, conflict: false });

  const apply = async (replaceExisting) => {
    setStatus({ busy: true, error: null, conflict: false });
    try {
      const { group } = await applyGroupKey({ payload: pending, enable, replaceExisting });
      setPending(null);
      setStatus({ busy: false, error: null, conflict: false });
      onApplied(`Joined ${group.name} as group ${group.groupNumber}.`);
    } catch (err) {
      const conflict = err instanceof ConnectError && err.code === Code.FailedPrecondition;
      setStatus({ busy: false, error: errorText(err), conflict });
    }
  };

  const onDecoded = (payload) => {
    setPending(payload);
    setStatus({ busy: false, error: null, conflict: false });
  };

  const group = pending?.group;

  return (
    <div className="lat-panel">
      <div className="panel-head"><h3>Join Group</h3></div>
      <div className="groups-help">
        Photograph another radio&apos;s Show key code. Nothing changes until you press Join group.
      </div>
      <QrScanInput onDecoded={onDecoded} decode={decodeGroupKeyText} placeholder={`${GROUP_KEY_PREFIX}…`} />
      {group && (
        <div className="groups-form">
          <div className="kv"><span className="k">Group</span><span className="v accent">{group.name}</span></div>
          <div className="kv"><span className="k">Number</span><span className="v">{group.groupNumber}</span></div>
          <div className="kv"><span className="k">Cipher</span><span className="v">{cipherLabel(group.cipherSuite)}</span></div>
          <div className="kv"><span className="k">From</span><span className="v">{pending.sourceHostname || '—'}</span></div>
          <div className="lat-field">
            <label>Start now</label>
            <Toggle on={enable} onClick={() => setEnable(e => !e)} labelOn="Yes" labelOff="No" ariaLabel="Start joined group now" />
          </div>
          <button type="button" className="lat-btn primary groups-primary" onClick={() => apply(false)} disabled={status.busy}>
            {status.busy ? 'Joining…' : 'Join group'}
          </button>
        </div>
      )}
      {status.error && <div className="lat-alert crit" role="alert">{status.error}</div>}
      {status.conflict && (
        <button type="button" className="lat-btn danger solid groups-primary" onClick={() => apply(true)} disabled={status.busy}>
          Replace stored group
        </button>
      )}
    </div>
  );
}

export default function SettingsGroups({ shareTimeoutMs = SHARE_TIMEOUT_MS }) {
  const [groups, setGroups] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [unavailable, setUnavailable] = useState(false);
  const [notice, setNotice] = useState(null);
  const [busy, setBusy] = useState(null);
  const [shared, setShared] = useState(null);
  const [ask, setAsk] = useState(null);

  const refresh = useCallback(async () => {
    try {
      const res = await listGroupKeys();
      setGroups(res.groups);
      setError(null);
      setUnavailable(false);
    } catch (err) {
      if (err instanceof ConnectError && err.code === Code.FailedPrecondition) {
        setUnavailable(true);
      } else {
        setError(errorText(err));
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useVisibleInterval(refresh, POLL_MS);

  const free = useMemo(() => freeGroupNumbers(groups), [groups]);

  const run = useCallback(async (groupNumber, action, message) => {
    setBusy(groupNumber);
    setNotice(null);
    try {
      await action();
      if (message) setNotice(message);
      await refresh();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  }, [refresh]);

  const onToggle = useCallback(
    (g) => run(g.groupNumber, () => setGroupKeyEnabled(g.groupNumber, !g.enabled)),
    [run],
  );

  const onDelete = useCallback((g) => {
    if (shared?.payload?.group?.groupNumber === g.groupNumber) setShared(null);
    return run(g.groupNumber, () => deleteGroupKey(g.groupNumber), `Deleted ${g.name}.`);
  }, [run, shared]);

  const onShare = useCallback(
    (g) => run(g.groupNumber, async () => setShared(await exportGroupKey(g.groupNumber))),
    [run],
  );

  const onAsk = useCallback((kind, group) => setAsk({ kind, group }), []);

  const onConfirm = useCallback(() => {
    const { kind, group } = ask;
    setAsk(null);
    if (kind === 'share') onShare(group);
    else onDelete(group);
  }, [ask, onShare, onDelete]);

  const onChanged = useCallback((message) => {
    setNotice(message);
    refresh();
  }, [refresh]);

  // Drop a shown key after a while, so it neither stays on screen nor
  // lingers in memory if the operator walks away.
  useEffect(() => {
    if (!shared) return undefined;
    const id = setTimeout(() => setShared(null), shareTimeoutMs);
    return () => clearTimeout(id);
  }, [shared, shareTimeoutMs]);

  if (loading) {
    return <div className="settings-loading"><div className="spinner"></div>Loading groups…</div>;
  }

  if (unavailable) {
    return (
      <div className="settings-groups">
        <h2 className="settings-h2">◇ MACsec Groups</h2>
        <div className="lat-panel"><div className="lat-empty">Group keying is not available on this node.</div></div>
      </div>
    );
  }

  return (
    <div className="settings-groups">
      <h2 className="settings-h2">◇ MACsec Groups</h2>
      {error && <div className="settings-banner crit">{error}</div>}
      {notice && <div className="settings-banner ok">{notice}</div>}

      <div className="lat-panel">
        <div className="panel-head">
          <h3>Groups</h3>
          <div className="actions"><button type="button" onClick={refresh}>refresh</button></div>
        </div>
        {ask && <ConfirmBar ask={ask} onConfirm={onConfirm} onCancel={() => setAsk(null)} />}
        {groups.length === 0 ? (
          <div className="lat-empty">No groups on this node.</div>
        ) : (
          <div className="table-scroll">
            <table className="lat-table">
              <thead>
                <tr>
                  <th>#</th><th>Name</th><th>State</th><th>Peers</th>
                  <th title="The member elected to hand out data keys. Members re-elect if it leaves.">
                    Key leader
                  </th>
                  <th>Fingerprint</th><th>Cipher</th><th></th>
                </tr>
              </thead>
              <tbody>
                {groups.map(g => (
                  <GroupRow
                    key={g.groupNumber}
                    group={g}
                    busy={busy !== null}
                    onToggle={onToggle}
                    onAsk={onAsk}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {shared && <SharePanel shared={shared} onClose={() => setShared(null)} />}

      <div className="groups-grid">
        <NewGroupPanel free={free} onCreated={onChanged} />
        <ImportPanel onApplied={onChanged} />
      </div>
    </div>
  );
}
