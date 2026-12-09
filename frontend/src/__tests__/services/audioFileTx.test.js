// =============================================================================
// audioFileTx.test.js — file TX feeds the IMBE encoder
// =============================================================================

import { describe, it, expect, vi, afterEach } from 'vitest';
import { startPlayback, stopPlayback } from '../../services/audioFileTx.js';

function createMockAudioContext() {
  const node = () => ({ connect: vi.fn(), disconnect: vi.fn() });
  return {
    destination: {},
    createBufferSource: vi.fn(() => ({ ...node(), start: vi.fn(), stop: vi.fn() })),
    createScriptProcessor: vi.fn(() => ({ ...node(), onaudioprocess: null })),
    createGain: vi.fn(() => ({ ...node(), gain: { value: 1 } })),
  };
}

describe('TestAudioFileTxPlayback', () => {
  afterEach(() => stopPlayback());

  it('hands each captured buffer to the encoder', () => {
    const ctx = createMockAudioContext();
    const encoder = { encode: vi.fn() };
    startPlayback({}, encoder, false, vi.fn(), ctx);

    const capture = ctx.createScriptProcessor.mock.results[0].value;
    const input = new Float32Array(1024).fill(0.25);
    capture.onaudioprocess({ inputBuffer: { getChannelData: () => input } });

    expect(encoder.encode).toHaveBeenCalledWith(input);
  });

  it('stops feeding the encoder after stopPlayback', () => {
    const ctx = createMockAudioContext();
    const encoder = { encode: vi.fn() };
    startPlayback({}, encoder, false, vi.fn(), ctx);
    const capture = ctx.createScriptProcessor.mock.results[0].value;

    stopPlayback();
    capture.onaudioprocess({ inputBuffer: { getChannelData: () => new Float32Array(1024) } });

    expect(encoder.encode).not.toHaveBeenCalled();
  });

  it('does nothing without an encoder', () => {
    const ctx = createMockAudioContext();
    startPlayback({}, null, false, vi.fn(), ctx);
    expect(ctx.createBufferSource).not.toHaveBeenCalled();
  });
});
