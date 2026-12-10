// p25Form.js — validation for the P25 / FNE gateway settings form
// (pages/P25Panel.jsx). Pure functions, no React.

export const MAX_RID = 0xFFFFFF;
const PSK_HEX_LEN = 64;

// Parses a whole number in [min, max]; null when it is not one.
function parseIntIn(text, min, max) {
  const t = String(text).trim();
  if (!/^\d+$/.test(t)) return null;
  const n = Number(t);
  return n >= min && n <= max ? n : null;
}

// Converts 64 hex digits to bytes; null when malformed.
export function hexToBytes(hex) {
  const t = hex.trim();
  if (t.length !== PSK_HEX_LEN || !/^[0-9a-fA-F]+$/.test(t)) return null;
  const out = new Uint8Array(t.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(t.slice(2 * i, 2 * i + 2), 16);
  return out;
}

// Validates the form; returns { req } for updateP25Config or { error }.
export function buildRequest(form, password, pskHex, clearPsk) {
  const radioId = form.radioId.trim() === '' ? 0 : parseIntIn(form.radioId, 0, MAX_RID);
  if (radioId === null) return { error: `Radio ID must be 0–${MAX_RID}.` };

  const talkGroups = [];
  for (const row of form.talkGroups) {
    const tg = parseIntIn(row.tg, 1, 64);
    const tgid = parseIntIn(row.tgid, 1, MAX_RID);
    if (tg === null || tgid === null) return { error: `Talk group rows need a channel 1–64 and a P25 ID 1–${MAX_RID}.` };
    talkGroups.push({ tg, tgid });
  }

  const peerId = form.peerId.trim() === '' ? 0 : parseIntIn(form.peerId, 0, 0xFFFFFFFF);
  if (peerId === null) return { error: 'Peer ID must be a whole number.' };

  const req = {
    radioId,
    fne: { enable: form.enable, address: form.address.trim(), peerId, identity: form.identity.trim(), talkGroups },
  };
  if (password !== '') req.fnePassword = password;
  if (clearPsk) {
    req.fnePresharedKey = new Uint8Array(0);
  } else if (pskHex.trim() !== '') {
    const psk = hexToBytes(pskHex);
    if (psk === null) return { error: `The preshared key must be ${PSK_HEX_LEN} hex digits.` };
    req.fnePresharedKey = psk;
  }
  return { req };
}

// Formats a key ID the way P25 tools show it: 4 hex digits.
export function keyIdHex(id) {
  return id.toString(16).toUpperCase().padStart(4, '0');
}

// Validates per-channel key ID text ({ [ch]: '1234' | '0x1234' | '' }); a
// blank channel is clear. Returns { map: { [ch]: keyId } } or { error }.
export function buildEncryption(rows) {
  const map = {};
  for (const [ch, text] of Object.entries(rows)) {
    const t = text.trim().replace(/^0x/i, '');
    if (t === '') continue;
    const id = /^[0-9a-fA-F]{1,4}$/.test(t) ? parseInt(t, 16) : 0;
    if (id === 0) return { error: `CH ${ch}: the key ID must be 1–FFFF in hex.` };
    map[Number(ch)] = id;
  }
  return { map };
}
