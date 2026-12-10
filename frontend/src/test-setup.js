import '@testing-library/jest-dom';

// Node 25+ defines its own localStorage / sessionStorage globals, which are
// undefined unless node runs with --localstorage-file, and they hide
// jsdom's. Give tests an in-memory Storage instead (per test file, like
// jsdom's).
class MemoryStorage {
  #items = new Map();
  get length() { return this.#items.size; }
  key(i) { return [...this.#items.keys()][i] ?? null; }
  getItem(k) { return this.#items.has(String(k)) ? this.#items.get(String(k)) : null; }
  setItem(k, v) { this.#items.set(String(k), String(v)); }
  removeItem(k) { this.#items.delete(String(k)); }
  clear() { this.#items.clear(); }
}

for (const name of ['localStorage', 'sessionStorage']) {
  if (!globalThis[name]) {
    Object.defineProperty(globalThis, name, { value: new MemoryStorage(), configurable: true, writable: true });
  }
}

// Stub ResizeObserver for jsdom (used by WidgetGrid).
if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

// Mock canvas getContext for jsdom (used by Sparkline, TopologyMap, etc.)
HTMLCanvasElement.prototype.getContext = function () {
  return {
    clearRect: () => {},
    beginPath: () => {},
    moveTo: () => {},
    lineTo: () => {},
    stroke: () => {},
    arc: () => {},
    fill: () => {},
    fillRect: () => {},
    fillText: () => {},
    measureText: () => ({ width: 0 }),
    setLineDash: () => {},
    scale: () => {},
    save: () => {},
    restore: () => {},
    clip: () => {},
    closePath: () => {},
    setTransform: () => {},
    translate: () => {},
    rotate: () => {},
    canvas: this,
    lineWidth: 1,
    strokeStyle: '',
    fillStyle: '',
    font: '',
    textAlign: '',
    textBaseline: '',
    globalAlpha: 1,
  };
};
