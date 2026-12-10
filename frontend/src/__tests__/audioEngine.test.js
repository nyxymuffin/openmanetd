// =============================================================================
// audioEngine.test.js — Tests for the core audio engine
// =============================================================================

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { cwd } from 'node:process';

let engine;

// The real codec: initAudio fetches imbe.wasm, which these tests serve from
// public/ so decode and encode run the actual vocoder.
// Vitest runs from frontend/.
const WASM = readFileSync(resolve(cwd(), 'public/imbe.wasm'));

// One IMBE codeword (11 bytes) — any bit pattern decodes to a frame.
const codeword = (fill = 0) => new Uint8Array(11).fill(fill);

// Reusable mock factories
function createMockGainNode() {
  return {
    gain: { value: 0 },
    connect: vi.fn(),
    disconnect: vi.fn(),
  };
}

function createMockCompressorNode() {
  return {
    threshold: { value: 0 },
    knee: { value: 0 },
    ratio: { value: 0 },
    attack: { value: 0 },
    release: { value: 0 },
    connect: vi.fn(),
    disconnect: vi.fn(),
  };
}

function createMockAudioContext() {
  const gainNode = createMockGainNode();
  return {
    sampleRate: 48000,
    destination: {},
    createGain: vi.fn(() => createMockGainNode()),
    createDynamicsCompressor: vi.fn(() => createMockCompressorNode()),
    createScriptProcessor: vi.fn(() => ({
      connect: vi.fn(),
      disconnect: vi.fn(),
      onaudioprocess: null,
    })),
    createMediaStreamSource: vi.fn(() => ({
      connect: vi.fn(),
      disconnect: vi.fn(),
    })),
    createBuffer: vi.fn(() => ({
      getChannelData: vi.fn(() => ({ set: vi.fn() })),
    })),
    createBufferSource: vi.fn(() => ({
      connect: vi.fn(),
      start: vi.fn(),
      stop: vi.fn(),
      buffer: null,
    })),
    audioWorklet: {
      addModule: vi.fn().mockRejectedValue(new Error('no worklet in test')),
    },
    _gainNode: gainNode,
  };
}

let mockCtx;

beforeEach(async () => {
  vi.resetModules();

  mockCtx = createMockAudioContext();
  vi.stubGlobal('AudioContext', vi.fn(function () { return mockCtx; }));
  vi.stubGlobal('webkitAudioContext', undefined);

  vi.stubGlobal('fetch', vi.fn(async () => ({
    ok: true,
    arrayBuffer: async () => WASM.buffer.slice(WASM.byteOffset, WASM.byteOffset + WASM.byteLength),
  })));

  vi.stubGlobal('AudioWorkletNode', undefined);
  vi.stubGlobal('SharedArrayBuffer', undefined);

  vi.stubGlobal('navigator', {
    mediaDevices: {
      getUserMedia: vi.fn().mockResolvedValue({
        getTracks: () => [{ stop: vi.fn() }],
      }),
      enumerateDevices: vi.fn().mockResolvedValue([]),
    },
  });

  engine = await import('../services/audioEngine.js');
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// initAudio
// ---------------------------------------------------------------------------

describe('TestAudioEngineInit', () => {
  it('creates AudioContext at 48kHz', async () => {
    await engine.initAudio(vi.fn());
    expect(AudioContext).toHaveBeenCalledWith({ sampleRate: 48000 });
  });

  it('is idempotent — second call returns same result', async () => {
    const result1 = await engine.initAudio(vi.fn());
    const result2 = await engine.initAudio(vi.fn());
    expect(AudioContext).toHaveBeenCalledTimes(1);
    expect(result1).toEqual(result2);
  });

  it('falls back to ScriptProcessor when no AudioWorklet', async () => {
    const logFn = vi.fn();
    const result = await engine.initAudio(logFn);
    expect(result.useWorklet).toBe(false);
    expect(mockCtx.createScriptProcessor).toHaveBeenCalled();
  });

  it('loads the IMBE codec', async () => {
    const logFn = vi.fn();
    await engine.initAudio(logFn);
    expect(fetch).toHaveBeenCalledWith('imbe.wasm');
    expect(logFn).toHaveBeenCalledWith('IMBE codec ready', 'info');
  });

  it('updates onPcm callback on subsequent initAudio calls', async () => {
    const firstPcm = vi.fn();
    const secondPcm = vi.fn();

    await engine.initAudio(vi.fn(), { onPcm: firstPcm });

    engine.decodeAndPlay(codeword(), 1, '10.0.0.1');
    expect(firstPcm).toHaveBeenCalledTimes(1);
    expect(secondPcm).not.toHaveBeenCalled();

    // Second initAudio call — should update the onPcm callback
    await engine.initAudio(vi.fn(), { onPcm: secondPcm });

    // AudioContext should NOT be recreated
    expect(AudioContext).toHaveBeenCalledTimes(1);

    engine.decodeAndPlay(codeword(), 1, '10.0.0.1');
    expect(secondPcm).toHaveBeenCalledTimes(1);
  });

  it('handles a missing codec file gracefully', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false, status: 404 })));

    const logFn = vi.fn();
    await engine.initAudio(logFn);
    expect(logFn).toHaveBeenCalledWith('IMBE codec unavailable: HTTP 404 — RX and TX disabled', 'err');
    expect(engine.getEncoder()).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// setVolume / setMicGain
// ---------------------------------------------------------------------------

describe('TestAudioEngineVolume', () => {
  it('setVolume sets gain node value', async () => {
    await engine.initAudio(vi.fn());
    // The gain node is created via createGain, find it
    const gainCall = mockCtx.createGain.mock.results[0].value;
    engine.setVolume(50);
    expect(gainCall.gain.value).toBe(0.5);
  });

  it('setVolume above 100 amplifies past unity', async () => {
    await engine.initAudio(vi.fn());
    const gainCall = mockCtx.createGain.mock.results[0].value;
    engine.setVolume(150);
    expect(gainCall.gain.value).toBe(1.5);
  });

  it('setMicGain stores gain value', () => {
    // setMicGain doesn't need initAudio
    expect(() => engine.setMicGain(60)).not.toThrow();
  });
});

describe('TestAudioEngineRxLimiter', () => {
  it('initAudio routes speaker gain through a limiter to destination', async () => {
    await engine.initAudio(vi.fn());
    expect(mockCtx.createDynamicsCompressor).toHaveBeenCalledTimes(1);

    const gainCall = mockCtx.createGain.mock.results[0].value;
    const limiter = mockCtx.createDynamicsCompressor.mock.results[0].value;
    expect(gainCall.connect).toHaveBeenCalledWith(limiter);
    expect(limiter.connect).toHaveBeenCalledWith(mockCtx.destination);
  });

  it('falls back to a direct connection when the API is missing', async () => {
    delete mockCtx.createDynamicsCompressor;
    await engine.initAudio(vi.fn());
    const gainCall = mockCtx.createGain.mock.results[0].value;
    expect(gainCall.connect).toHaveBeenCalledWith(mockCtx.destination);
  });
});

describe('TestAudioEngineTxChain', () => {
  it('startMic wires source through gain and limiter into the processor', async () => {
    await engine.initAudio(vi.fn());
    await engine.startMic(vi.fn(), vi.fn());

    const source = mockCtx.createMediaStreamSource.mock.results[0].value;
    // createGain order: rx gain (init), tx gain, mic silent gain.
    const txGain = mockCtx.createGain.mock.results[1].value;
    // createDynamicsCompressor order: rx limiter (init), tx limiter.
    const txLimiter = mockCtx.createDynamicsCompressor.mock.results[1].value;
    const procResults = mockCtx.createScriptProcessor.mock.results;
    const micProcessor = procResults[procResults.length - 1].value;

    expect(source.connect).toHaveBeenCalledWith(txGain);
    expect(txGain.connect).toHaveBeenCalledWith(txLimiter);
    expect(txLimiter.connect).toHaveBeenCalledWith(micProcessor);
  });

  it('setMicGain drives the live tx gain node past unity', async () => {
    await engine.initAudio(vi.fn());
    await engine.startMic(vi.fn(), vi.fn());

    const txGain = mockCtx.createGain.mock.results[1].value;
    engine.setMicGain(150);
    expect(txGain.gain.value).toBe(1.5);
  });

  it('onaudioprocess forwards samples without a second gain multiply', async () => {
    await engine.initAudio(vi.fn());
    const onMicLevel = vi.fn();
    engine.setMicGain(50); // 0.5 — applied by the graph node, not the copy loop
    await engine.startMic(vi.fn(), onMicLevel);

    const procResults = mockCtx.createScriptProcessor.mock.results;
    const micProcessor = procResults[procResults.length - 1].value;

    const input = new Float32Array(4).fill(0.5);
    micProcessor.onaudioprocess({
      inputBuffer: { getChannelData: () => input },
    });

    expect(onMicLevel).toHaveBeenCalledTimes(1);
    const seen = onMicLevel.mock.calls[0][0];
    expect(seen[0]).toBeCloseTo(0.5); // not 0.25: gain lives in the graph now
  });

  it('encodes mic audio into one 11-byte frame per 960 samples', async () => {
    await engine.initAudio(vi.fn());
    const onEncoded = vi.fn();
    await engine.startMic(onEncoded, vi.fn());

    const procResults = mockCtx.createScriptProcessor.mock.results;
    const micProcessor = procResults[procResults.length - 1].value;
    const buffer = new Float32Array(1024).fill(0.1);

    // 3 × 1024 samples = 3072 → three full 960-sample frames.
    for (let i = 0; i < 3; i++) {
      micProcessor.onaudioprocess({ inputBuffer: { getChannelData: () => buffer } });
    }

    expect(onEncoded).toHaveBeenCalledTimes(3);
    expect(onEncoded.mock.calls[0][0].byteLength).toBe(11);
  });

  it('resetEncoder drops a partly filled frame', async () => {
    await engine.initAudio(vi.fn());
    const onEncoded = vi.fn();
    engine.setEncoderCallback(onEncoded);
    const enc = engine.getEncoder();

    enc.encode(new Float32Array(900));
    engine.resetEncoder();
    enc.encode(new Float32Array(900));
    expect(onEncoded).not.toHaveBeenCalled();

    enc.encode(new Float32Array(60));
    expect(onEncoded).toHaveBeenCalledTimes(1);
  });
});

// ---------------------------------------------------------------------------
// decodeAndPlay
// ---------------------------------------------------------------------------

describe('TestAudioEngineDecodeAndPlay', () => {
  it('decodes an IMBE frame into 960 samples tagged with its source', async () => {
    const onPcm = vi.fn();
    await engine.initAudio(vi.fn(), { onPcm });
    engine.decodeAndPlay(codeword(0x55), 3, '10.0.0.7');

    expect(onPcm).toHaveBeenCalledTimes(1);
    const [pcm, ch, srcIP] = onPcm.mock.calls[0];
    expect(pcm).toBeInstanceOf(Float32Array);
    expect(pcm.length).toBe(960);
    expect(ch).toBe(3);
    expect(srcIP).toBe('10.0.0.7');
  });

  it('drops payloads that are not one codeword', async () => {
    const onPcm = vi.fn();
    await engine.initAudio(vi.fn(), { onPcm });

    engine.decodeAndPlay(new Uint8Array(40), 1, '10.0.0.1'); // Opus-sized
    engine.decodeAndPlay(new Uint8Array(10), 1, '10.0.0.1');

    expect(onPcm).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// Pending Rx frame buffer (pre-init buffering)
// ---------------------------------------------------------------------------

describe('TestAudioEnginePendingRxBuffer', () => {
  it('flushes buffered frames in order after initAudio', async () => {
    engine.decodeAndPlay(codeword(1), 1, '10.0.0.1');
    engine.decodeAndPlay(codeword(2), 3, '10.0.0.5');
    engine.decodeAndPlay(codeword(3), 1, '10.0.0.3');

    const onPcm = vi.fn();
    await engine.initAudio(vi.fn(), { onPcm });

    expect(onPcm.mock.calls.map(([, ch, ip]) => [ch, ip])).toEqual([
      [1, '10.0.0.1'],
      [3, '10.0.0.5'],
      [1, '10.0.0.3'],
    ]);
  });

  it('caps the pending buffer at 50 frames', async () => {
    for (let i = 0; i < 60; i++) {
      engine.decodeAndPlay(codeword(i), 1, '10.0.0.1');
    }

    const onPcm = vi.fn();
    await engine.initAudio(vi.fn(), { onPcm });
    expect(onPcm).toHaveBeenCalledTimes(50);
  });

  it('clears the pending buffer after flush', async () => {
    engine.decodeAndPlay(codeword(), 1, '10.0.0.1');

    const onPcm = vi.fn();
    await engine.initAudio(vi.fn(), { onPcm });
    expect(onPcm).toHaveBeenCalledTimes(1);

    // A post-init frame decodes at once and does not replay the buffered one.
    engine.decodeAndPlay(codeword(), 1, '10.0.0.1');
    expect(onPcm).toHaveBeenCalledTimes(2);
  });

  it('does not flush if the codec fails to load', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
    engine.decodeAndPlay(codeword(), 1, '10.0.0.1');

    const onPcm = vi.fn();
    await engine.initAudio(vi.fn(), { onPcm });
    expect(onPcm).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// enumerateDevices
// ---------------------------------------------------------------------------

describe('TestAudioEngineEnumerateDevices', () => {
  it('separates inputs and outputs', async () => {
    navigator.mediaDevices.enumerateDevices.mockResolvedValue([
      { kind: 'audioinput', deviceId: 'mic1', label: 'Mic' },
      { kind: 'audiooutput', deviceId: 'spk1', label: 'Speaker' },
      { kind: 'videoinput', deviceId: 'cam1', label: 'Camera' },
    ]);

    const result = await engine.enumerateDevices();
    expect(result.inputs).toHaveLength(1);
    expect(result.outputs).toHaveLength(1);
    expect(result.inputs[0].deviceId).toBe('mic1');
    expect(result.outputs[0].deviceId).toBe('spk1');
  });

  it('returns empty arrays when mediaDevices unavailable', async () => {
    vi.stubGlobal('navigator', {});
    vi.resetModules();
    const eng = await import('../services/audioEngine.js');

    const result = await eng.enumerateDevices();
    expect(result).toEqual({ inputs: [], outputs: [] });
  });
});

// ---------------------------------------------------------------------------
// startMic / stopMic
// ---------------------------------------------------------------------------

describe('TestAudioEngineMic', () => {
  it('startMic acquires microphone with constraints', async () => {
    await engine.initAudio(vi.fn());
    await engine.startMic(vi.fn(), vi.fn());
    expect(navigator.mediaDevices.getUserMedia).toHaveBeenCalledWith({
      audio: expect.objectContaining({
        echoCancellation: true,
        noiseSuppression: true,
        autoGainControl: true,
      }),
    });
  });

  it('stopMic releases mic tracks', async () => {
    const mockTrack = { stop: vi.fn() };
    navigator.mediaDevices.getUserMedia.mockResolvedValue({
      getTracks: () => [mockTrack],
    });

    await engine.initAudio(vi.fn());
    await engine.startMic(vi.fn(), vi.fn());
    engine.stopMic();
    expect(mockTrack.stop).toHaveBeenCalled();
  });

  it('startMic logs error and returns when mediaDevices unavailable', async () => {
    vi.stubGlobal('navigator', {});
    vi.resetModules();
    const eng = await import('../services/audioEngine.js');

    const logFn = vi.fn();
    await eng.initAudio(logFn);
    await eng.startMic(vi.fn(), vi.fn());
    expect(logFn).toHaveBeenCalledWith(
      expect.stringContaining('Mic unavailable'),
      'err'
    );
  });

  it('startMicMonitor returns false when mediaDevices unavailable', async () => {
    vi.stubGlobal('navigator', {});
    vi.resetModules();
    const eng = await import('../services/audioEngine.js');
    await eng.initAudio(vi.fn());

    const result = await eng.startMicMonitor(vi.fn());
    expect(result).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// playBuffer
// ---------------------------------------------------------------------------

describe('TestAudioEnginePlayBuffer', () => {
  it('creates buffer source and plays', async () => {
    await engine.initAudio(vi.fn());
    const pcm = new Float32Array([0.1, 0.2, 0.3]);
    const src = engine.playBuffer(pcm);
    expect(mockCtx.createBuffer).toHaveBeenCalledWith(1, 3, 48000);
    expect(mockCtx.createBufferSource).toHaveBeenCalled();
    expect(src).toBeTruthy();
  });

  it('returns null for empty pcm', async () => {
    await engine.initAudio(vi.fn());
    expect(engine.playBuffer(null)).toBeNull();
    expect(engine.playBuffer(new Float32Array(0))).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// resetEncoder
// ---------------------------------------------------------------------------

describe('TestAudioEngineResetEncoder', () => {
  it('resets without error', () => {
    expect(() => engine.resetEncoder()).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// encoder callback
// ---------------------------------------------------------------------------

describe('TestAudioEngineEncoderCallback', () => {
  it('set and clear encoder callback', () => {
    const cb = vi.fn();
    engine.setEncoderCallback(cb);
    engine.clearEncoderCallback();
    // No direct assertion on internal state, but ensure no errors
  });
});

// ---------------------------------------------------------------------------
// getAudioContext / getEncoder
// ---------------------------------------------------------------------------

describe('TestAudioEngineGetters', () => {
  it('getAudioContext returns null before init', () => {
    expect(engine.getAudioContext()).toBeNull();
  });

  it('getAudioContext returns context after init', async () => {
    await engine.initAudio(vi.fn());
    expect(engine.getAudioContext()).toBeTruthy();
  });

  it('getEncoder returns encoder after init', async () => {
    await engine.initAudio(vi.fn());
    expect(typeof engine.getEncoder().encode).toBe('function');
  });
});
