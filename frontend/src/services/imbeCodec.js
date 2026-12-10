// =============================================================================
// imbeCodec.js — P25 IMBE codec for the web client (WebAssembly)
// =============================================================================
//
// The mesh carries 88-bit P25 IMBE: one 11-byte codeword per 20 ms frame.
// imbe.wasm (built by tools/imbe-wasm/build.sh from dvmvocoder) encodes and
// decodes it, resampling between the AudioContext's 48 kHz and IMBE's 8 kHz
// with the same filter the node uses. This module turns Float32 audio into
// the 960-sample int16 frames it works on.

import { FRAME_SIZE } from '../constants.js';

export const IMBE_FRAME_BYTES = 11;

// The module is a WASI reactor; libc links in a few stdio imports it never
// calls in practice. Stub them so instantiation needs no WASI runtime.
function wasiStubs(module) {
  const stubs = {};
  for (const imp of WebAssembly.Module.imports(module)) {
    if (imp.kind !== 'function') continue;
    stubs[imp.module] ??= {};
    stubs[imp.module][imp.name] = () => 52; // ENOSYS
  }
  return stubs;
}

// Clamps a Float32 sample to int16.
function toS16(v) {
  const s = Math.round(v * 32768);
  return s > 32767 ? 32767 : s < -32768 ? -32768 : s;
}

// loadImbe(bytes) instantiates the codec from the wasm file's bytes and
// returns { createEncoder, createDecoder }. Each encoder and decoder keeps
// its own vocoder state, like one stream on the node.
export async function loadImbe(bytes) {
  const module = await WebAssembly.compile(bytes);
  const instance = await WebAssembly.instantiate(module, wasiStubs(module));
  const x = instance.exports;
  x._initialize?.();

  // Buffers in wasm memory, shared by every stream (calls are synchronous).
  const pcmPtr = x.imbe_alloc(FRAME_SIZE * 2);
  const cwPtr = x.imbe_alloc(IMBE_FRAME_BYTES);
  // Views must be re-created if memory grows, so look them up per call.
  const pcmView = () => new Int16Array(x.memory.buffer, pcmPtr, FRAME_SIZE);
  const cwView = () => new Uint8Array(x.memory.buffer, cwPtr, IMBE_FRAME_BYTES);

  return {
    // createEncoder(onFrame) returns an encoder that accepts Float32 audio
    // of any length and calls onFrame(ArrayBuffer) with each 11-byte
    // codeword as 20 ms frames fill.
    createEncoder(onFrame) {
      const enc = x.imbe_enc_new();
      if (!enc) throw new Error('IMBE encoder allocation failed');
      const frame = new Int16Array(FRAME_SIZE);
      let fill = 0;

      return {
        encode(samples) {
          for (let i = 0; i < samples.length; i++) {
            frame[fill++] = toS16(samples[i]);
            if (fill < FRAME_SIZE) continue;
            fill = 0;
            pcmView().set(frame);
            x.imbe_enc_frame(enc, pcmPtr, cwPtr);
            onFrame(cwView().slice().buffer);
          }
        },
        // reset drops a partly filled frame, so a new transmission does not
        // start with the tail of the last one.
        reset() {
          fill = 0;
        },
      };
    },

    // createDecoder() returns a decoder whose decode(codeword) gives 960
    // Float32 samples, or null for a payload that is not one codeword.
    createDecoder() {
      const dec = x.imbe_dec_new();
      if (!dec) throw new Error('IMBE decoder allocation failed');

      return {
        decode(codeword) {
          if (!codeword || codeword.length !== IMBE_FRAME_BYTES) return null;
          cwView().set(codeword);
          x.imbe_dec_frame(dec, cwPtr, pcmPtr);
          const s16 = pcmView();
          const out = new Float32Array(FRAME_SIZE);
          for (let i = 0; i < FRAME_SIZE; i++) out[i] = s16[i] / 32768;
          return out;
        },
      };
    },
  };
}
