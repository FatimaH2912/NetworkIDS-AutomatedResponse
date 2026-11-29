import { useEffect, useRef, useState } from 'react';
import { motion } from 'motion/react';
import { Starfield, MotionToggle, Mark } from './Sky.jsx';
import Tunnel from './Tunnel.jsx';
import MaskedHeading from './MaskedHeading.jsx';
import SwarmCursor from './SwarmCursor.jsx';

export const EASE = [0.22, 1, 0.36, 1];

// Staggered rise for the contents of a glass card.
export const rise = {
  hidden: { opacity: 0, y: 10 },
  show: (i = 0) => ({ opacity: 1, y: 0, transition: { duration: 0.7, delay: 0.55 + i * 0.07, ease: EASE } }),
};
// Faster cross-fade when the card swaps between views (sign in, forgot, sent).
export const swap = {
  initial: { opacity: 0, y: 8 },
  animate: { opacity: 1, y: 0, transition: { duration: 0.45, ease: EASE } },
  exit: { opacity: 0, y: -6, transition: { duration: 0.2, ease: EASE } },
};

// Follows the pause toggle (data-still on <html>) as it changes.
function useStill() {
  const read = () => document.documentElement.dataset.still === 'on';
  const [still, setStill] = useState(read);
  useEffect(() => {
    const mo = new MutationObserver(() => setStill(read()));
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-still'] });
    return () => mo.disconnect();
  }, []);
  return still;
}

export const isCalm = () =>
  window.matchMedia('(prefers-reduced-motion: reduce)').matches || document.documentElement.dataset.still === 'on';

// The sign-in world: starfield, wormhole, brand, motion toggle and one glass card.
export default function AuthScene({ warp, leaving, bodyRef, labelledBy, foot, children }) {
  const card = useRef(null);
  const still = useStill();

  // The glass catches a soft highlight where the pointer is.
  function glint(e) {
    const r = card.current.getBoundingClientRect();
    card.current.style.setProperty('--mx', `${e.clientX - r.left}px`);
    card.current.style.setProperty('--my', `${e.clientY - r.top}px`);
  }

  return (
    <div className={`login ${leaving ? 'is-leaving' : ''}`}>
      <Starfield />
      <Tunnel warp={warp} />
      {/* A small swarm of "packets" that follows the pointer, behind the glass. It circles
          the button under the pointer and pulses on click; it fades when the pointer leaves. */}
      <SwarmCursor className="login-swarm" scope=".login" targets="button, a"
        count={220} size={1.7} spread={74} speed={0.8} swirl={0.45} tail={0.6} trail={0.9} wander={0.4} depth={0.6}
        color="#BFD8FF" accentColor="#FF9A8C" idle="hide" clickEffect="pulse" intro={false}
        enabled={!still && !leaving} />
      <p className="login-brand"><Mark size={22} /><span>Hybrid IDS</span></p>
      <div className="login-still"><MotionToggle /></div>

      <main className="login-stage">
        <div className="login-col">
          <motion.section
            ref={card}
            onPointerMove={glint}
            className="glass"
            aria-labelledby={labelledBy}
            initial={{ opacity: 0, y: 24, scale: 0.97, filter: 'blur(14px)' }}
            animate={{ opacity: 1, y: 0, scale: 1, filter: 'blur(0px)' }}
            transition={{ duration: 1.1, delay: 0.25, ease: EASE }}
          >
            <div ref={bodyRef} className="glass-body">{children}</div>
          </motion.section>
          {foot && (
            <motion.p className="login-foot" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 1, delay: 1.1 }}>
              {foot}
            </motion.p>
          )}
        </div>
      </main>
      <div className="login-ring" aria-hidden="true" />
    </div>
  );
}

export function shake(el) {
  if (!el || isCalm()) return;
  el.animate(
    [{ transform: 'none' }, { transform: 'translateX(-9px)' }, { transform: 'translateX(7px)' }, { transform: 'translateX(-4px)' }, { transform: 'translateX(2px)' }, { transform: 'none' }],
    { duration: 480, easing: 'cubic-bezier(.22,1,.36,1)' },
  );
}

export function GlassHead({ id, title, sub, i = 0, animateIn = true }) {
  return (
    <motion.div className="glass-head" variants={rise} initial={animateIn ? 'hidden' : false} animate="show" custom={i}>
      <span className="glass-mark"><Mark size={34} /></span>
      <GlassTitle id={id} text={title} />
      {sub && <p className="glass-sub">{sub}</p>}
    </motion.div>
  );
}

// Card title: a nebula drifting through the letters, outlined, rising word by word.
// Longer titles get slightly smaller type so every title stays on one line.
export function GlassTitle({ id, text }) {
  const scale = Math.min(0.19, 1.62 / Math.max(6, text.length));
  return (
    <MaskedHeading id={id} tag="h1" className="glass-title" text={text}
      reveal={isCalm() ? 'none' : 'rise'} delay={0.15} duration={1.2} stagger={0.12}
      textScale={scale} weight={700} tracking={-0.018} lineHeight={1.1}
      fillScale={1.35} parallax={22} drift={16}
      outline outlineColor="rgba(233, 236, 247, .28)" outlineWidth={0.6} />
  );
}

export function PasswordField({ label, value, onChange, reveal, onReveal, autoComplete, invalid, describedBy, autoFocus }) {
  return (
    <label className="gfield">
      <input type={reveal ? 'text' : 'password'} autoComplete={autoComplete} required placeholder=" " value={value}
        onChange={(e) => onChange(e.target.value)} aria-invalid={invalid || undefined} aria-describedby={describedBy} autoFocus={autoFocus} />
      <span>{label}</span>
      <button type="button" className="gfield-eye" onClick={onReveal} aria-label={reveal ? 'Hide password' : 'Show password'} aria-pressed={reveal}>
        {reveal ? 'Hide' : 'Show'}
      </button>
    </label>
  );
}
