// Browser features jsdom doesn't provide, stubbed so components can render in tests.
import { afterEach } from 'vitest';
import { cleanup } from '@testing-library/react';

afterEach(() => { cleanup(); sessionStorage.clear(); });

if (!window.matchMedia) {
  window.matchMedia = (query) => ({ matches: false, media: query, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} });
}
class NoopObserver { observe() {} unobserve() {} disconnect() {} takeRecords() { return []; } }
window.IntersectionObserver ??= NoopObserver;
window.ResizeObserver ??= NoopObserver;
