// =============================================================================
// SettingsGroups.jsx — this node's MACsec group: status, create, share, join
// =============================================================================
//
// A node is in at most one group. Its key is shared by the members over the
// mesh, and its VLAN, ID and subnet derive from the group name. Members elect
// a key leader (the MKA key server) among themselves. Status polls every 5 s
// while the tab is visible. Showing a key is the only action that fetches key
// material: it sits behind a confirm, and the response lives in state only
// until the share panel closes.

import { useCallback, useEffect, useState } from 'react';
import { Code, ConnectError } from '@connectrpc/connect';
import LatSelect from '../components/LatSelect.jsx';
import QrScanInput from '../components/QrScanInput.jsx';
import { useVisibleInterval } from '../hooks/useVisibleInterval.js';
import {
  applyGroupKey,
  deleteGroupKey,
  exportGroupKey,
  generateGroupKey,
  getGroupKey,
  setGroupKeyEnabled,
} from '../services/groupKeyApi.js';
import {
  cipherLabel,
  decodeGroupKeyText,
  GROUP_KEY_PREFIX,
  groupTitle,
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

const KEY_LEADER_HINT = 'The member elected to hand out data keys. Members re-elect if it leaves.';

// errorText prefers the server's own message over the code prefix.
function errorText(err) {
  if (err instanceof ConnectError) return err.rawMessage || err.message;
  return err?.message ?? String(err);
}

function isConflict(err) {
  return err instanceof ConnectError && err.code === Code.FailedPrecondition;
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

// ConfirmBar sits at the top of the group panel so its warning is the first
// thing in view on a phone.
function ConfirmBar({ ask, group, onConfirm, onCancel }) {
  const sharing = ask === 'share';
  const text = sharing
    ? `Show the key for ${group.name}? Anyone who sees the code can join this group.`
    : `Leave ${group.name}? This erases its key from this node and stops the group.`;
  const buttonClass = sharing ? 'lat-btn primary' : 'lat-btn danger solid';
  const buttonLabel = sharing ? 'Show key' : 'Leave group';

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

function CurrentGroupPanel({ group, busy, ask, onRefresh, onToggle, onAsk, onConfirm, onCancel }) {
  if (!group) {
    return (
      <div className="lat-panel">
        <div className="panel-head">
          <h3>This Node&apos;s Group</h3>
          <div className="actions"><button type="button" onClick={onRefresh}>refresh</button></div>
        </div>
        <div className="lat-empty">This node is not in a group.</div>
      </div>
    );
  }

  const st = stateInfo(group.status?.state);
  const detail = group.status?.detail;
  const toggleLabel = `${group.enabled ? 'Disable' : 'Enable'} group ${group.name}`;

  return (
    <div className="lat-panel">
      <div className="panel-head">
        <h3>This Node&apos;s Group</h3>
        <div className="actions"><button type="button" onClick={onRefresh}>refresh</button></div>
      </div>
      {ask && <ConfirmBar ask={ask} group={group} onConfirm={onConfirm} onCancel={onCancel} />}
      <div className="kv"><span className="k">Group</span><span className="v accent">{groupTitle(group)}</span></div>
      <div className="kv">
        <span className="k">State</span>
        <span className="v"><span className={`lat-chip ${st.tone}`}><span className="dot"></span>{st.label}</span></span>
      </div>
      {detail && <div className="groups-detail">{detail}</div>}
      <div className="kv"><span className="k">Peers</span><span className="v">{group.status?.peerCount ?? 0}</span></div>
      <div className="kv" title={KEY_LEADER_HINT}>
        <span className="k">Key leader</span><span className="v">{keyLeaderLabel(group.status)}</span>
      </div>
      <div className="kv"><span className="k">Fingerprint</span><span className="v groups-fp">{group.keyFingerprint || '—'}</span></div>
      <div className="kv"><span className="k">Cipher</span><span className="v">{cipherLabel(group.cipherSuite)}</span></div>
      <div className="kv"><span className="k">Subnet</span><span className="v">{group.subnet || '—'}</span></div>
      <div className="kv"><span className="k">VLAN</span><span className="v">{group.vlanId || '—'}</span></div>
      <div className="groups-actions groups-current-actions">
        <Toggle on={group.enabled} disabled={busy} onClick={onToggle} ariaLabel={toggleLabel} />
        <button type="button" className="lat-btn ghost groups-primary" disabled={busy} onClick={() => onAsk('share')}>
          Show key
        </button>
        <button type="button" className="lat-btn danger groups-primary" disabled={busy} onClick={() => onAsk('leave')}>
          Leave group
        </button>
      </div>
    </div>
  );
}

function SharePanel({ shared, onClose }) {
  const [showText, setShowText] = useState(false);
  const group = shared.payload.group;

  return (
    <div className="lat-panel groups-share">
      <div className="panel-head">
        <h3>Share {group.name}</h3>
        <div className="actions"><button type="button" onClick={onClose}>hide</button></div>
      </div>
      <div className="groups-share-grid">
        {/* The SVG is this node's own authenticated API output, not user content. */}
        <div className="lat-qr" dangerouslySetInnerHTML={{ __html: shared.svg }} />
        <div>
          <div className="kv"><span className="k">Group</span><span className="v accent">{group.name}</span></div>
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

// ReplaceButton appears after the node refused a change because it is
// already in a group; pressing it repeats the change with replace set.
function ReplaceButton({ current, busy, onClick }) {
  return (
    <button type="button" className="lat-btn danger solid groups-primary" onClick={onClick} disabled={busy}>
      {current ? `Replace ${current}` : 'Replace current group'}
    </button>
  );
}

function NewGroupPanel({ current, onCreated }) {
  const [name, setName] = useState('');
  const [cipher, setCipher] = useState(MacsecCipherSuite.UNSPECIFIED);
  const [enable, setEnable] = useState(true);
  const [status, setStatus] = useState({ busy: false, error: null, conflict: false });

  const trimmed = name.trim();
  const canCreate = trimmed !== '' && !status.busy;

  const create = async (replaceExisting) => {
    setStatus({ busy: true, error: null, conflict: false });
    try {
      const { group } = await generateGroupKey({ name: trimmed, cipherSuite: cipher, enable, replaceExisting });
      setName('');
      setStatus({ busy: false, error: null, conflict: false });
      onCreated(`Created ${groupTitle(group)}.`);
    } catch (err) {
      setStatus({ busy: false, error: errorText(err), conflict: isConflict(err) });
    }
  };

  return (
    <div className="lat-panel">
      <div className="panel-head"><h3>New Group</h3></div>
      <div className="groups-help">
        Every radio that joins uses this name, so pick one your team will recognise. The group&apos;s ID comes from the name. While a radio is in a group it reaches only the group&apos;s members.
      </div>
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
          <label>Cipher</label>
          <LatSelect ariaLabel="Cipher" value={cipher} onChange={setCipher} options={CIPHER_OPTIONS} />
        </div>
        <div className="lat-field">
          <label>Start now</label>
          <Toggle on={enable} onClick={() => setEnable(e => !e)} labelOn="Yes" labelOff="No" ariaLabel="Start now" />
        </div>
        <button type="button" className="lat-btn primary groups-primary" onClick={() => create(false)} disabled={!canCreate}>
          {status.busy ? 'Creating…' : 'Create group'}
        </button>
        {status.error && <div className="lat-alert crit" role="alert">{status.error}</div>}
        {status.conflict && <ReplaceButton current={current} busy={status.busy} onClick={() => create(true)} />}
      </div>
    </div>
  );
}

function ImportPanel({ current, onApplied }) {
  const [pending, setPending] = useState(null);
  const [enable, setEnable] = useState(true);
  const [status, setStatus] = useState({ busy: false, error: null, conflict: false });

  const apply = async (replaceExisting) => {
    setStatus({ busy: true, error: null, conflict: false });
    try {
      const { group } = await applyGroupKey({ payload: pending, enable, replaceExisting });
      setPending(null);
      setStatus({ busy: false, error: null, conflict: false });
      onApplied(`Joined ${groupTitle(group)}.`);
    } catch (err) {
      setStatus({ busy: false, error: errorText(err), conflict: isConflict(err) });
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
      {status.conflict && <ReplaceButton current={current} busy={status.busy} onClick={() => apply(true)} />}
    </div>
  );
}

export default function SettingsGroups({ shareTimeoutMs = SHARE_TIMEOUT_MS }) {
  const [group, setGroup] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [unavailable, setUnavailable] = useState(false);
  const [notice, setNotice] = useState(null);
  const [busy, setBusy] = useState(false);
  const [shared, setShared] = useState(null);
  const [ask, setAsk] = useState(null);

  const refresh = useCallback(async () => {
    try {
      const res = await getGroupKey();
      setGroup(res.group ?? null);
      setError(null);
      setUnavailable(false);
    } catch (err) {
      if (isConflict(err)) {
        setUnavailable(true);
      } else {
        setError(errorText(err));
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useVisibleInterval(refresh, POLL_MS);

  const run = useCallback(async (action, message) => {
    setBusy(true);
    setNotice(null);
    try {
      await action();
      if (message) setNotice(message);
      await refresh();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }, [refresh]);

  const onToggle = useCallback(
    () => run(() => setGroupKeyEnabled(!group.enabled)),
    [run, group],
  );

  const onConfirm = useCallback(() => {
    const kind = ask;
    setAsk(null);
    if (kind === 'share') {
      run(async () => setShared(await exportGroupKey()));
      return;
    }
    setShared(null);
    run(() => deleteGroupKey(), `Left ${group.name}.`);
  }, [ask, run, group]);

  const onChanged = useCallback((message) => {
    setShared(null);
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
    return <div className="settings-loading"><div className="spinner"></div>Loading group…</div>;
  }

  if (unavailable) {
    return (
      <div className="settings-groups">
        <h2 className="settings-h2">◇ MACsec Group</h2>
        <div className="lat-panel"><div className="lat-empty">Group keying is not available on this node.</div></div>
      </div>
    );
  }

  const current = group?.name ?? null;

  return (
    <div className="settings-groups">
      <h2 className="settings-h2">◇ MACsec Group</h2>
      {error && <div className="settings-banner crit">{error}</div>}
      {notice && <div className="settings-banner ok">{notice}</div>}

      <CurrentGroupPanel
        group={group}
        busy={busy}
        ask={ask}
        onRefresh={refresh}
        onToggle={onToggle}
        onAsk={setAsk}
        onConfirm={onConfirm}
        onCancel={() => setAsk(null)}
      />

      {shared && <SharePanel shared={shared} onClose={() => setShared(null)} />}

      <div className="groups-grid">
        <NewGroupPanel current={current} onCreated={onChanged} />
        <ImportPanel current={current} onApplied={onChanged} />
      </div>
    </div>
  );
}
