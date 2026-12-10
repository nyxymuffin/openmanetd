// =============================================================================
// P25Panel.jsx — Radio ID, DVM FNE gateway and talk group keys
// (CommsService.GetP25Config / UpdateP25Config / ImportKeyContainer)
// =============================================================================
//
// Every node sets its radio ID here. The one gateway node per mesh also
// enables the FNE link and maps mesh talk groups to P25 talk group IDs.
// Secrets (FNE password, preshared key, key container password) are
// write-only: the device only reports whether they are set. Each talk group
// can be bound to a traffic key ID to encrypt it. Saving restarts comms when
// it is running.

import React, { useState, useRef, useCallback, useEffect } from 'react';
import { fetchP25Config, updateP25Config, importKeyContainer } from '../services/commsApi.js';
import { CHANNELS_DEF } from '../constants.js';
import { buildEncryption, buildRequest, keyIdHex } from '../utils/p25Form.js';

// Turns a config into editable form text.
function toForm(cfg) {
  return {
    radioId: cfg.radioId ? String(cfg.radioId) : '',
    enable: cfg.fne.enable,
    address: cfg.fne.address,
    peerId: cfg.fne.peerId ? String(cfg.fne.peerId) : '',
    identity: cfg.fne.identity,
    talkGroups: cfg.fne.talkGroups.map(({ tg, tgid }) => ({ tg: String(tg), tgid: String(tgid) })),
  };
}

// Turns the encrypted talk group map into per-channel key ID text.
function toEncForm(cfg) {
  return Object.fromEntries(CHANNELS_DEF.map(({ ch }) => {
    const kid = cfg.encryptedTalkGroups[ch];
    return [ch, kid ? keyIdHex(kid) : ''];
  }));
}

export default function P25Panel({ channelNames = {}, onRadioId }) {
  const [cfg, setCfg] = useState(null);            // last config from the device
  const [form, setForm] = useState(null);          // editable copy
  const [loadError, setLoadError] = useState(false);
  const [password, setPassword] = useState('');    // write-only; blank keeps the current one
  const [pskHex, setPskHex] = useState('');        // write-only; blank keeps the current one
  const [clearPsk, setClearPsk] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState(null);    // { tone, text }
  const [ekcFile, setEkcFile] = useState(null);
  const [ekcPassword, setEkcPassword] = useState('');
  const [importing, setImporting] = useState(false);
  const [importMsg, setImportMsg] = useState(null); // { tone, text }
  const [encForm, setEncForm] = useState({});      // { [ch]: key ID hex text }
  const [encSaving, setEncSaving] = useState(false);
  const [encMsg, setEncMsg] = useState(null);      // { tone, text }
  const fileRef = useRef(null);

  const applyConfig = useCallback((next) => {
    setCfg(next);
    setForm(toForm(next));
    setEncForm(toEncForm(next));
    onRadioId?.(next.radioId);
  }, [onRadioId]);

  useEffect(() => {
    let live = true;
    fetchP25Config().then((next) => {
      if (!live) return;
      if (next === null) setLoadError(true);
      else applyConfig(next);
    });
    return () => { live = false; };
  }, [applyConfig]);

  const setField = (key) => (e) => setForm((f) => ({ ...f, [key]: e.target.value }));
  const setRow = (i, key) => (e) => setForm((f) => ({
    ...f,
    talkGroups: f.talkGroups.map((r, j) => (j === i ? { ...r, [key]: e.target.value } : r)),
  }));
  const addRow = () => setForm((f) => ({ ...f, talkGroups: [...f.talkGroups, { tg: '', tgid: '' }] }));
  const removeRow = (i) => setForm((f) => ({ ...f, talkGroups: f.talkGroups.filter((_, j) => j !== i) }));
  const toggleGateway = () => setForm((f) => ({ ...f, enable: !f.enable }));
  const toggleClearPsk = () => setClearPsk((v) => !v);

  const save = async (e) => {
    e.preventDefault();
    const built = buildRequest(form, password, pskHex, clearPsk);
    if (built.error) {
      setSaveMsg({ tone: 'crit', text: built.error });
      return;
    }
    setSaving(true);
    setSaveMsg(null);
    const res = await updateP25Config(built.req);
    setSaving(false);
    if (res.error) {
      setSaveMsg({ tone: 'crit', text: res.error });
      return;
    }
    applyConfig(res.config);
    setPassword('');
    setPskHex('');
    setClearPsk(false);
    setSaveMsg({ tone: 'ok', text: 'Saved.' });
  };

  const saveEncryption = async (e) => {
    e.preventDefault();
    const built = buildEncryption(encForm);
    if (built.error) {
      setEncMsg({ tone: 'crit', text: built.error });
      return;
    }
    setEncSaving(true);
    setEncMsg(null);
    const res = await updateP25Config({ encryptedTalkGroups: built.map });
    setEncSaving(false);
    if (res.error) {
      setEncMsg({ tone: 'crit', text: res.error });
      return;
    }
    setCfg(res.config);
    setEncForm(toEncForm(res.config));
    setEncMsg({ tone: 'ok', text: 'Saved.' });
  };

  const importKeys = async (e) => {
    e.preventDefault();
    if (!ekcFile || ekcPassword === '') return;
    setImporting(true);
    setImportMsg(null);
    const bytes = new Uint8Array(await ekcFile.arrayBuffer());
    const res = await importKeyContainer(bytes, ekcPassword);
    setImporting(false);
    if (res.error) {
      setImportMsg({ tone: 'crit', text: res.error });
      return;
    }
    setEkcPassword('');
    setEkcFile(null);
    if (fileRef.current) fileRef.current.value = ''; // the same file can be picked again
    const ids = res.keyIds.map((id) => `0x${keyIdHex(id)}`).join(', ');
    const skipped = res.skipped ? ` · ${res.skipped} unusable key${res.skipped === 1 ? '' : 's'} skipped` : '';
    setImportMsg({ tone: 'ok', text: `Loaded AES-256 keys ${ids}${skipped}.` });
    const next = await fetchP25Config();
    if (next !== null) setCfg(next);
  };

  if (loadError) {
    return (
      <div className="lat-panel">
        <div className="panel-head"><h3>P25 / FNE Gateway</h3></div>
        <div className="lat-alert crit">P25 settings unavailable — request failed.</div>
      </div>
    );
  }
  if (form === null) {
    return (
      <div className="lat-panel">
        <div className="panel-head"><h3>P25 / FNE Gateway</h3></div>
        <div className="comms-device-audio-empty">Loading…</div>
      </div>
    );
  }

  const pwState = cfg.fne.passwordSet ? 'SET' : 'NOT SET';
  const pskState = cfg.fne.presharedKeySet ? 'SET · LINK ENCRYPTED' : 'NOT SET · USE A VPN';
  const keyState = cfg.keyFilePresent ? 'PRESENT' : 'MISSING';
  const canImport = ekcFile !== null && ekcPassword !== '' && !importing;
  const keyOptions = cfg.keyIds.map(keyIdHex);
  const keyHint = keyOptions.length > 0
    ? `Keys on this node: ${keyOptions.join(', ')}.`
    : 'No key IDs listed: import keys first (a .ekc key file is only read when comms starts).';

  return (
    <div className="lat-panel">
      <div className="panel-head"><h3>P25 / FNE Gateway</h3></div>

      <form className="comms-p25-form" onSubmit={save}>
        <div className="lat-field">
          <label htmlFor="p25-rid">Radio ID</label>
          <input id="p25-rid" className="lat-input" inputMode="numeric" placeholder="0 = none"
            value={form.radioId} onChange={setField('radioId')} disabled={saving} />
          <span className="hint">This node&apos;s 24-bit P25 ID (1–16777215), sent with its voice. Unique per node.</span>
        </div>

        <button type="button" className={`lat-toggle${form.enable ? ' on' : ''}`} aria-pressed={form.enable}
          onClick={toggleGateway} disabled={saving}>
          <span className="track"><span className="thumb"></span></span>
          <span className="label">FNE gateway (one node per mesh)</span>
        </button>

        {form.enable && (
          <>
            <div className="lat-field">
              <label htmlFor="p25-addr">FNE address</label>
              <input id="p25-addr" className="lat-input" placeholder="fne.example.org:62031"
                value={form.address} onChange={setField('address')} disabled={saving} />
            </div>
            <div className="lat-field">
              <label htmlFor="p25-peer">Peer ID</label>
              <input id="p25-peer" className="lat-input" inputMode="numeric"
                value={form.peerId} onChange={setField('peerId')} disabled={saving} />
            </div>
            <div className="lat-field">
              <label htmlFor="p25-ident">Identity</label>
              <input id="p25-ident" className="lat-input" maxLength={32}
                value={form.identity} onChange={setField('identity')} disabled={saving} />
            </div>
            <div className="lat-field">
              <label htmlFor="p25-pw">FNE password · {pwState}</label>
              <input id="p25-pw" className="lat-input" type="password" autoComplete="new-password"
                placeholder="leave blank to keep" value={password}
                onChange={(e) => setPassword(e.target.value)} disabled={saving} />
            </div>
            <div className="lat-field">
              <label htmlFor="p25-psk">Preshared key · {pskState}</label>
              <input id="p25-psk" className="lat-input" type="password" autoComplete="off"
                placeholder="64 hex digits · leave blank to keep" value={pskHex}
                onChange={(e) => setPskHex(e.target.value)} disabled={saving || clearPsk} />
              <span className="hint">Needed over the open internet; must match the FNE.</span>
            </div>
            {cfg.fne.presharedKeySet && (
              <button type="button" className={`lat-toggle${clearPsk ? ' on' : ''}`} aria-pressed={clearPsk}
                onClick={toggleClearPsk} disabled={saving}>
                <span className="track"><span className="thumb"></span></span>
                <span className="label">Remove preshared key</span>
              </button>
            )}

            <fieldset className="lat-field">
              <legend>Bridged talk groups · channel → P25 TGID</legend>
              {form.talkGroups.map((row, i) => (
                <div className="comms-p25-tg-row" key={i}>
                  <input className="lat-input" inputMode="numeric" aria-label={`Row ${i + 1} channel`}
                    placeholder="CH" value={row.tg} onChange={setRow(i, 'tg')} disabled={saving} />
                  <input className="lat-input" inputMode="numeric" aria-label={`Row ${i + 1} P25 talk group ID`}
                    placeholder="TGID" value={row.tgid} onChange={setRow(i, 'tgid')} disabled={saving} />
                  <button type="button" className="lat-btn ghost sm" aria-label={`Remove row ${i + 1}`}
                    onClick={() => removeRow(i)} disabled={saving}>✕</button>
                </div>
              ))}
              <button type="button" className="lat-btn ghost sm" onClick={addRow} disabled={saving}>+ Add talk group</button>
            </fieldset>
          </>
        )}

        {saveMsg && <div className={`lat-alert ${saveMsg.tone}`}>{saveMsg.text}</div>}
        <button type="submit" className="lat-btn primary" disabled={saving}>
          {saving ? 'Saving…' : 'Save'}
        </button>
      </form>

      <form className="comms-p25-form" onSubmit={importKeys}>
        <div className="kv">
          <span className="k">Key file</span>
          <span className={`v ${cfg.keyFilePresent ? 'ok' : 'warn'}`}>{cfg.keyFile} · {keyState}</span>
        </div>
        <div className="lat-field">
          <label htmlFor="p25-ekc">Key container (.ekc from KFDtool / KFDEKC)</label>
          <input id="p25-ekc" ref={fileRef} className="comms-p25-file" type="file" accept=".ekc"
            onChange={(e) => setEkcFile(e.target.files?.[0] ?? null)} disabled={importing} />
          <button type="button" className="lat-btn ghost" onClick={() => fileRef.current?.click()} disabled={importing}>
            {ekcFile ? ekcFile.name : 'Choose .ekc file'}
          </button>
        </div>
        <div className="lat-field">
          <label htmlFor="p25-ekc-pw">Container password</label>
          <input id="p25-ekc-pw" className="lat-input" type="password" autoComplete="off"
            value={ekcPassword} onChange={(e) => setEkcPassword(e.target.value)} disabled={importing} />
          <span className="hint">Replaces this node&apos;s talk group keys with the container&apos;s AES-256 traffic keys. The password is not stored.</span>
        </div>
        {importMsg && <div className={`lat-alert ${importMsg.tone}`}>{importMsg.text}</div>}
        <button type="submit" className="lat-btn" disabled={!canImport}>
          {importing ? 'Unlocking…' : 'Import keys'}
        </button>
      </form>

      <form className="comms-p25-form" onSubmit={saveEncryption}>
        <fieldset className="lat-field">
          <legend>Encrypted talk groups · key ID (hex, blank = clear)</legend>
          <datalist id="p25-key-ids">
            {keyOptions.map((id) => <option key={id} value={id} />)}
          </datalist>
          {CHANNELS_DEF.map(({ ch }) => (
            <div className="comms-p25-enc-row" key={ch}>
              <label htmlFor={`p25-enc-${ch}`}>CH {ch}{channelNames[ch] ? ` · ${channelNames[ch]}` : ''}</label>
              <input id={`p25-enc-${ch}`} className="lat-input" list="p25-key-ids" autoComplete="off"
                placeholder="CLEAR" maxLength={6} value={encForm[ch] ?? ''}
                onChange={(e) => setEncForm((f) => ({ ...f, [ch]: e.target.value }))} disabled={encSaving} />
            </div>
          ))}
          <span className="hint">{keyHint} Encrypted talk groups refuse clear calls.</span>
        </fieldset>
        {encMsg && <div className={`lat-alert ${encMsg.tone}`}>{encMsg.text}</div>}
        <button type="submit" className="lat-btn" disabled={encSaving}>
          {encSaving ? 'Saving…' : 'Save encryption'}
        </button>
      </form>
    </div>
  );
}
