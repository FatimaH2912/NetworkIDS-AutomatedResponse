// Masked heading: media shows through the letters, drifting and following the pointer.
// Adapted from React Bits' <MaskedHeading /> (MIT, reactbits.dev). Changes for this project:
// GSAP is replaced by a small requestAnimationFrame tween, the media is a nebula painted
// on a canvas in the Constellation palette, and the app's pause toggle counts as reduced motion.
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef } from 'react';
import './MaskedHeading.css';

const clamp = (v, a, b) => (v < a ? a : v > b ? b : v);
const EASES = {
  'power4.out': (t) => 1 - (1 - t) ** 5,
  'power3.out': (t) => 1 - (1 - t) ** 4,
  'expo.out': (t) => (t >= 1 ? 1 : 1 - 2 ** (-10 * t)),
};
const calm = () =>
  window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches || document.documentElement.dataset.still === 'on';

// Tween a list of state objects from `from` to `to`, each with its own delay.
function tweenStates(states, from, to, { duration, delay, ease, onUpdate, onDone }) {
  const fn = EASES[ease] || EASES['power3.out'];
  const keys = Object.keys(to);
  states.forEach((st) => Object.assign(st, from));
  onUpdate();
  let raf = 0;
  const t0 = performance.now();
  const total = duration * 1000 + Math.max(...states.map((_, i) => delay(i))) * 1000;
  const tick = (now) => {
    const el = now - t0;
    states.forEach((st, i) => {
      const p = clamp((el - delay(i) * 1000) / (duration * 1000), 0, 1);
      const k = fn(p);
      for (const key of keys) st[key] = from[key] + (to[key] - from[key]) * k;
    });
    onUpdate();
    if (el < total) raf = requestAnimationFrame(tick);
    else onDone?.();
  };
  raf = requestAnimationFrame(tick);
  return () => cancelAnimationFrame(raf);
}

// A nebula in the Constellation palette, painted once and reused by every heading.
let nebulaUrl = null;
export function nebula() {
  if (nebulaUrl) return nebulaUrl;
  const W = 960;
  const H = 420;
  const c = document.createElement('canvas');
  c.width = W; c.height = H;
  const g = c.getContext('2d');
  let seed = 7;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) - 1) / 2147483646;
  const base = g.createLinearGradient(0, 0, W, H);
  base.addColorStop(0, '#C9C2F5');
  base.addColorStop(0.45, '#E9ECF7');
  base.addColorStop(1, '#A9CBFF');
  g.fillStyle = base; g.fillRect(0, 0, W, H);
  const cloud = (x, y, r, col, a) => {
    const rg = g.createRadialGradient(x, y, 0, x, y, r);
    rg.addColorStop(0, col.replace('A', a)); rg.addColorStop(1, col.replace('A', 0));
    g.fillStyle = rg; g.fillRect(0, 0, W, H);
  };
  g.globalCompositeOperation = 'multiply';
  for (let i = 0; i < 9; i += 1) cloud(rnd() * W, rnd() * H, 120 + rnd() * 220, 'rgba(140,123,217,A)', 0.55 + rnd() * 0.3);
  for (let i = 0; i < 5; i += 1) cloud(rnd() * W, rnd() * H, 90 + rnd() * 160, 'rgba(95,140,230,A)', 0.5);
  g.globalCompositeOperation = 'screen';
  cloud(W * 0.72, H * 0.35, 170, 'rgba(255,122,107,A)', 0.55);
  cloud(W * 0.2, H * 0.7, 150, 'rgba(94,214,193,A)', 0.35);
  for (let i = 0; i < 6; i += 1) cloud(rnd() * W, rnd() * H, 60 + rnd() * 120, 'rgba(255,255,255,A)', 0.6);
  for (let i = 0; i < 260; i += 1) {
    const r = rnd() < 0.08 ? 1.6 : 0.7;
    g.fillStyle = `rgba(255,255,255,${0.5 + rnd() * 0.5})`;
    g.beginPath(); g.arc(rnd() * W, rnd() * H, r, 0, Math.PI * 2); g.fill();
  }
  nebulaUrl = c.toDataURL('image/jpeg', 0.86);
  return nebulaUrl;
}

export default function MaskedHeading({
  text = 'Designed in the details',
  tag = 'h2',
  src = '',
  fillScale = 1.25,
  parallax = 26,
  drift = 18,
  outline = false,
  outlineColor = '',
  outlineWidth = 1,
  reveal = 'rise',
  duration = 1.1,
  stagger = 0.09,
  delay = 0,
  align = 'center',
  weight = 700,
  tracking = -0.03,
  lineHeight = 1.06,
  textScale = 0.115,
  className = '',
  style,
  ...rest
}) {
  const rootRef = useRef(null);
  const measureRef = useRef(null);
  const mediaRef = useRef(null);
  const layerRef = useRef(null);
  const wordRefs = useRef([]);
  const baseRefs = useRef([]);
  const glyphRefs = useRef([]);
  const lineRefs = useRef([]);
  const boxesRef = useRef([]);
  const statesRef = useRef([]);
  const offsetRef = useRef({ x: 0, y: 0, tx: 0, ty: 0 });

  const clipId = `mh-${useId().replace(/[^a-zA-Z0-9_-]/g, '')}`;
  const words = useMemo(() => String(text).split(/\s+/).filter(Boolean), [text]);
  const glyphs = useMemo(() => words.flatMap((word, w) => Array.from(word).map((char) => ({ char, w }))), [words]);
  const settings = useRef({});
  settings.current = { fillScale, parallax, drift, textScale };

  const place = useCallback(() => {
    const root = rootRef.current;
    const media = mediaRef.current;
    if (!root || !media) return;
    const s = settings.current;
    const off = offsetRef.current;
    const maxX = Math.max(0, ((s.fillScale - 1) / 2) * root.clientWidth);
    const maxY = Math.max(0, ((s.fillScale - 1) / 2) * root.clientHeight);
    media.style.transform = `translate3d(${clamp(off.x, -maxX, maxX).toFixed(2)}px, ${clamp(off.y, -maxY, maxY).toFixed(2)}px, 0) scale(${s.fillScale})`;
  }, []);

  const renderGlyphs = useCallback(() => {
    const boxes = boxesRef.current;
    const states = statesRef.current;
    glyphRefs.current.forEach((glyph, i) => {
      if (!glyph) return;
      const box = boxes[i];
      const st = states[i];
      if (!box || !st || (st.x === 0 && st.y === 0 && st.s === 1)) {
        glyph.removeAttribute('transform');
        return;
      }
      const sc = Math.max(st.s, 0.0001);
      const tx = box.cx * (1 - sc) + st.x * (box.cx - box.lc);
      const ty = box.cy * (1 - sc) + st.y;
      glyph.setAttribute('transform', `translate(${tx.toFixed(2)} ${ty.toFixed(2)}) scale(${sc.toFixed(4)})`);
    });
  }, []);

  // Measure every letter of the real (transparent) heading and lay the SVG letters on top.
  const sync = useCallback(() => {
    const root = rootRef.current;
    const measure = measureRef.current;
    if (!root || !measure) return;
    root.style.fontSize = `${clamp(root.clientWidth * settings.current.textScale, 20, 200).toFixed(1)}px`;
    const cs = window.getComputedStyle(measure);
    const fontPx = parseFloat(cs.fontSize) || 48;
    const rootRect = root.getBoundingClientRect();
    const ratio = root.offsetWidth ? rootRect.width / root.offsetWidth || 1 : 1;
    const range = document.createRange();
    const boxes = [];
    let index = 0;
    wordRefs.current.forEach((box, w) => {
      const base = baseRefs.current[w];
      const node = box?.firstChild;
      if (!box || !base || !node || node.nodeType !== 3) { index += Array.from(box?.textContent ?? '').length; return; }
      const boxRect = box.getBoundingClientRect();
      const baseline = base.offsetTop;
      let offset = 0;
      for (const char of Array.from(node.data)) {
        range.setStart(node, offset);
        range.setEnd(node, offset + char.length);
        offset += char.length;
        const r = range.getBoundingClientRect();
        const x = box.offsetLeft + (r.left - boxRect.left) / ratio;
        const width = r.width / ratio;
        boxes[index] = { x, y: baseline, w: width, cx: x + width / 2, cy: baseline - fontPx * 0.36, lc: 0 };
        index += 1;
      }
    });
    const lines = new Map();
    boxes.forEach((b) => {
      const line = lines.get(b.y) ?? { left: Infinity, right: -Infinity };
      line.left = Math.min(line.left, b.x); line.right = Math.max(line.right, b.x + b.w);
      lines.set(b.y, line);
    });
    boxes.forEach((b) => { const l = lines.get(b.y); b.lc = (l.left + l.right) / 2; });
    boxesRef.current = boxes;
    boxes.forEach((b, i) => {
      for (const el of [glyphRefs.current[i], lineRefs.current[i]]) {
        if (!el) continue;
        el.setAttribute('x', b.x.toFixed(2));
        el.setAttribute('y', `${b.y}`);
        el.style.fontFamily = cs.fontFamily; el.style.fontSize = cs.fontSize; el.style.fontWeight = cs.fontWeight;
        el.style.fontStyle = cs.fontStyle; el.style.letterSpacing = cs.letterSpacing;
      }
    });
    renderGlyphs();
    place();
  }, [place, renderGlyphs]);

  // Idle drift and pointer parallax.
  useEffect(() => {
    const root = rootRef.current;
    if (!root) return undefined;
    let alive = true;
    let needsSync = false;
    let raf = 0;
    let last = 0;
    let clock = 0;
    let visible = true;
    const off = offsetRef.current;
    const frame = (now) => {
      raf = 0;
      if (needsSync) { needsSync = false; sync(); }
      const dt = last ? Math.min(0.05, (now - last) / 1000) : 0;
      last = now;
      const s = settings.current;
      const still = calm();
      if (still) { off.x = 0; off.y = 0; } else {
        clock += dt;
        const ease = 1 - Math.exp(-dt / 0.18);
        off.x += (off.tx + Math.sin(clock * 0.21) * s.drift - off.x) * ease;
        off.y += (off.ty + Math.cos(clock * 0.17) * s.drift * 0.6 - off.y) * ease;
      }
      place();
      if (visible && !still && alive) raf = requestAnimationFrame(frame);
    };
    const wake = () => { if (!raf && alive) { last = 0; raf = requestAnimationFrame(frame); } };
    const ro = new ResizeObserver(() => { needsSync = true; wake(); });
    ro.observe(root);
    document.fonts?.ready?.then(() => alive && sync()).catch(() => {});
    const onMove = (e) => {
      const r = root.getBoundingClientRect();
      const p = settings.current.parallax;
      off.tx = clamp(((e.clientX - r.left) / (r.width || 1)) * 2 - 1, -1, 1) * -p;
      off.ty = clamp(((e.clientY - r.top) / (r.height || 1)) * 2 - 1, -1, 1) * -p;
      wake();
    };
    const onLeave = () => { off.tx = 0; off.ty = 0; wake(); };
    const io = new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; if (visible) wake(); });
    io.observe(root);
    // The pointer is tracked across the whole card, not only the letters.
    const host = root.closest('.glass') || root;
    host.addEventListener('pointermove', onMove);
    host.addEventListener('pointerleave', onLeave);
    const still = new MutationObserver(wake);
    still.observe(document.documentElement, { attributes: true, attributeFilter: ['data-still'] });
    wake();
    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      ro.disconnect(); io.disconnect(); still.disconnect();
      host.removeEventListener('pointermove', onMove);
      host.removeEventListener('pointerleave', onLeave);
    };
  }, [place, sync]);

  useLayoutEffect(() => { sync(); }, [sync, words, tag, align, weight, tracking, lineHeight, textScale, outline]);

  // Entrance.
  useLayoutEffect(() => {
    const layer = layerRef.current;
    const states = glyphs.map(() => ({ x: 0, y: 0, s: 1 }));
    statesRef.current = states;
    if (!states.length || !layer) return undefined;
    layer.style.opacity = '';
    if (reveal === 'none' || calm()) { renderGlyphs(); return undefined; }
    const em = parseFloat(window.getComputedStyle(rootRef.current).fontSize) || 48;
    let stop = () => {};
    if (reveal === 'rise') {
      stop = tweenStates(states, { x: 0, y: em * 1.15, s: 1 }, { y: 0 }, { duration, delay: (i) => delay + glyphs[i].w * stagger, ease: 'power4.out', onUpdate: renderGlyphs });
    } else if (reveal === 'scale') {
      stop = tweenStates(states, { x: 0, y: em * 0.1, s: 0 }, { y: 0, s: 1 }, { duration, delay: (i) => delay + i * stagger * 0.35, ease: 'expo.out', onUpdate: renderGlyphs });
    } else if (reveal === 'blur') {
      layer.style.opacity = '0';
      layer.style.filter = `blur(${(em * 0.3).toFixed(1)}px)`;
      const focus = [{ v: 0 }];
      stop = tweenStates(states, { x: 0.22, y: 0, s: 1 }, { x: 0 }, {
        duration: duration * 1.2, delay: () => delay, ease: 'expo.out',
        onUpdate: () => {
          renderGlyphs();
          const k = 1 - (states[0]?.x ?? 0) / 0.22;
          focus[0].v = k;
          layer.style.opacity = k.toFixed(3);
          layer.style.filter = k < 0.99 ? `blur(${(em * 0.3 * (1 - k)).toFixed(1)}px)` : '';
        },
      });
    }
    return () => stop();
  }, [reveal, duration, stagger, delay, glyphs, renderGlyphs]);

  const Tag = tag;
  return (
    <Tag ref={rootRef} className={`masked-heading ${className}`.trim()}
      style={{ textAlign: align, fontWeight: weight, letterSpacing: `${tracking}em`, lineHeight, ...style }} {...rest}>
      <span ref={measureRef} className="masked-heading__measure">
        {words.map((word, i) => (
          <span key={`${word}-${i}`} ref={(el) => { wordRefs.current[i] = el; }} className="masked-heading__word">
            {word}
            <i ref={(el) => { baseRefs.current[i] = el; }} className="masked-heading__baseline" />
          </span>
        ))}
      </span>
      <svg className="masked-heading__defs" aria-hidden="true" focusable="false">
        <defs>
          <clipPath id={clipId} clipPathUnits="userSpaceOnUse">
            {glyphs.map((g, i) => <text key={i} ref={(el) => { glyphRefs.current[i] = el; }}>{g.char}</text>)}
          </clipPath>
        </defs>
      </svg>
      <span ref={layerRef} className="masked-heading__reveal">
        <span className="masked-heading__clip" style={{ clipPath: `url(#${clipId})` }}>
          <span ref={mediaRef} className="masked-heading__media">
            <img className="masked-heading__source" src={src || nebula()} alt="" draggable={false} />
          </span>
        </span>
      </span>
      {outline && (
        <svg className="masked-heading__outline" aria-hidden="true" focusable="false"
          style={{ stroke: outlineColor || 'currentColor', strokeWidth: Math.max(0, outlineWidth) }}>
          {glyphs.map((g, i) => <text key={i} ref={(el) => { lineRefs.current[i] = el; }}>{g.char}</text>)}
        </svg>
      )}
    </Tag>
  );
}
