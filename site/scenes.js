// Disk OS's five pictures, for the page maker in packages/labs-frame. The disk, its sizes and its files are made up.
const WORK = '#2fe081', BUILT = '#ff7433', DONE = '#7fb0ff', FULL = '#ff2d55';
const noise = (n) => { const v = Math.sin(n * 91.7 + 4.3) * 43758.5453; return v - Math.floor(v); };
const NAMES = {
  [WORK]: ['Your code', 'Unsaved edits', '.env', 'A database'],
  [BUILT]: ['node_modules', '.next', 'dist', 'target', '__pycache__'],
  [DONE]: ['A finished copy'],
};
const SAYS = { [WORK]: 'never touched', [BUILT]: 'can be rebuilt', [DONE]: 'held for 24 hours' };

export const front = {
  size: [10, 6.6, 12],
  camera(aspect, wide) {
    if (aspect < 1.05) return { yaw: 0.66, pitch: 0.4, zoom: 1, x: 0.05, y: -0.12 };
    if (wide > 430 && aspect < 1.45) return { yaw: 0.62, pitch: 0.34, zoom: 0.9, x: 0.06, y: -0.16 }; // the sharing card: clear of the number
    return { yaw: 0.62, pitch: 0.34, zoom: 1.12, x: 0.16, y: -0.06 };
  },
  start(s) {
    const SIDE = 8, SIZE = 256, MOST = SIDE * SIDE * 6, say = s.say();
    const wall = s.box({ y: 0, w: 8.5, h: 6.3, d: 8.5, color: WORK, ghost: 1, fade: 0.8, pick: false });
    const tag = s.label('', { cls: 'is-lit' }).show(false);
    const spare = Array.from({ length: MOST + 90 }, (_, i) => s.box({ w: 0.86, h: 0.92, d: 0.86, fade: 0, about: i }));
    const facts = spare.map(() => null), piles = Array.from({ length: SIDE * SIDE }, () => []), held = [];
    const free = spare.map((_, i) => i);
    const place = (cell, k) => ({ x: (cell % SIDE) - 3.5, z: Math.floor(cell / SIDE) - 3.5, y: k * 0.98 + 0.04 });
    let n = 0, phase = 'fill', rest = 0, owed = 0;
    const count = () => piles.reduce((a, p) => a + p.length, 0);
    const tell = (words) => { const left = Math.max(2, Math.round(SIZE * (1 - count() / MOST))); say(`${left} GB free`, words); wall.to({ color: left < 26 ? FULL : left < 90 ? BUILT : WORK, fade: left < 26 ? 1.3 : 0.8 }, { speed: 4 }); };
    const keys = () => { clean.disabled = phase === 'cleaned' || !count(); undo.disabled = !held.length || phase === 'fill'; };
    function drop(now) {
      let cell = -1;
      for (let t = 0; t < 12 && cell < 0; t++) { const c = Math.floor(noise(n * 7 + t * 3.1) * piles.length); if (piles[c].length < 6) cell = c; }
      if (cell < 0) cell = piles.findIndex((p) => p.length < 6);
      if (cell < 0 || !free.length) return false;
      const i = free.pop(), pile = piles[cell], at = place(cell, pile.length), roll = noise(n * 13 + 5);
      const work = facts.filter((f) => f?.kind === WORK).length, done = facts.filter((f) => f?.kind === DONE).length;
      const kind = work < 70 && roll < 0.3 ? WORK : done < 16 && roll > 0.94 ? DONE : BUILT;
      const names = NAMES[kind];
      facts[i] = { kind, cell, name: names[Math.floor(noise(n * 3) * names.length)] };
      pile.push(i);
      const glow = kind === WORK ? 0.85 : kind === DONE ? 0.7 : 0.2 + noise(n) * 0.35;
      spare[i].set({ ...at, y: now ? at.y : at.y + 5 + noise(n * 5) * 2, h: 0.92, w: 0.86, d: 0.86, color: kind, glow: now ? glow : 1.5, fade: now ? 1 : 0 }).to({ ...at, glow, fade: 1 }, { speed: 7 });
      n += 1;
      return true;
    }
    function sweep() {
      let k = 0;
      piles.forEach((pile, cell) => {
        const stay = [];
        for (const i of pile) {
          const b = spare[i], f = facts[i];
          if (f.kind === WORK) stay.push(i);
          else if (f.kind === DONE) { b.to({ x: (held.length % 8) * 0.78 - 3.7, z: 5 + Math.floor(held.length / 8) * 0.78, y: 0.04, w: 0.62, h: 0.62, d: 0.62, glow: 0.9 }, { delay: 0.5, speed: 3.5 }); held.push(i); } else {
            b.to({ y: b.at('y') + 5, fade: 0, glow: 1.6, w: 0.3, d: 0.3, h: 0.3 }, { delay: noise(k++) * 0.7, speed: 3.4 });
            facts[i] = null;
            free.unshift(i);
          }
        }
        piles[cell] = stay;
        stay.forEach((i, j) => spare[i].to({ ...place(cell, j), glow: 1.05 }, { delay: 0.9, speed: 5 }));
      });
      phase = 'cleaned'; rest = 9;
      tell(`Your work is still here. ${held.length} finished copies on hold.`);
      keys();
    }
    function back() {
      for (const i of held.splice(0)) { const f = facts[i]; if (piles[f.cell].length > 5) f.cell = piles.findIndex((p) => p.length < 6); const at = place(f.cell, piles[f.cell].length); piles[f.cell].push(i); spare[i].to({ ...at, w: 0.86, h: 0.92, d: 0.86, glow: 0.7 }, { speed: 4 }); }
      tell('The finished copies are back.');
      rest = 6;
      keys();
    }
    function refill() {
      for (const i of held.splice(0)) { spare[i].to({ fade: 0, h: 0.02 }, { speed: 3 }); facts[i] = null; free.unshift(i); }
      phase = 'fill'; keys();
    }
    const clean = s.button('Clean it safely', sweep, { main: true });
    const undo = s.button('Undo', back);
    for (let i = 0; i < (s.calm ? MOST * 0.95 : 150); i++) drop(true);
    if (s.calm) phase = 'full';
    tell(s.calm ? 'Nearly full.' : 'Agents are working.');
    keys();
    return {
      frame(time, dt) {
        if (!dt) return;
        if (phase === 'fill') {
          owed += dt * 42;
          while (owed > 1) { owed -= 1; drop(false); }
          if (count() > MOST * 0.965) { phase = 'full'; rest = 5; tell('Nearly full. Time to clean.'); } else tell('Agents are working.');
          keys();
        } else if ((rest -= dt) < 0) { if (phase === 'full') sweep(); else refill(); }
      },
      hover(b) {
        const f = b && facts[b.about];
        if (f) tag.text(`${f.name}: ${SAYS[f.kind]}`).move({ x: b.at('x'), y: b.at('y') + 1, z: b.at('z') });
        tag.show(!!f);
      },
    };
  },
};

export const one = {
  size: [8.6, 4, 3],
  camera: { yaw: 0.4, pitch: 0.34, zoom: 1.02 },
  start(s) {
    const rows = [['node_modules', 3.5, BUILT], ['Old copies', 2.5, DONE], ['Builds', 1.8, BUILT], ['Caches', 1.2, BUILT], ['Your code', 0.5, WORK]];
    const towers = rows.map(([name, h, color], i) => { const x = (i - 2) * 1.75, b = s.box({ x, w: 1.1, h, d: 1.1, color, glow: 0.3 }); return { b, x, tag: s.label(name, { on: b }) }; });
    const scan = s.box({ w: 0.05, h: 3.9, d: 1.9, color: '#d8ffe7', glow: 1.3, fade: 0.9, pick: false });
    return {
      frame(time) {
        const x = s.calm ? -2.4 : -5 + ((time * 2.1) % 11.5);
        scan.set({ x, fade: Math.abs(x) > 4.6 ? 0 : 0.9 });
        towers.forEach(({ b, x: at, tag }, i) => { const near = Math.max(0, 1 - Math.abs(x - at) / 1.1); b.set({ glow: 0.32 + (i ? 0 : 0.35) + near * 0.8 }); tag.el.className = near > 0.3 || !i ? 'is-lit' : 'is-dim'; });
      },
    };
  },
};

export const two = {
  size: [7.6, 3.4, 3.6],
  camera: { yaw: 0.36, pitch: 0.5, zoom: 1.0, y: -0.04 },
  start(s) {
    const spot = (i, z) => ({ x: (i - 1) * 2.4, z });
    const go = ['node_modules', '.next', 'dist'].map((name, i) => { const at = { ...spot(i, -1.7), y: 0, w: 1.5, h: [1.9, 1.6, 1.35][i], d: 1.5 }, b = s.box({ ...at, color: BUILT, glow: 0.45 }); return { b, at, tag: s.label(name, { on: b, cls: '' }) }; });
    const keep = ['Your code', 'Unsaved edits', '.env'].map((name, i) => { const b = s.box({ ...spot(i, 1.3), w: 1.5, h: 0.6, d: 1.5, color: WORK, glow: 0.6 }); s.label(name, { on: b }); return b; });
    let was = null;
    return {
      frame(time) {
        const out = !s.calm && time % 7 > 2.6;
        if (out === was) return;
        was = out;
        go.forEach(({ b, at, tag }, i) => { b.to(out ? { y: 3.4, fade: 0, glow: 1.5, w: 0.6, d: 0.6, h: 0.5 } : { ...at, fade: 1, glow: 0.45 }, { delay: i * 0.22, speed: out ? 2.6 : 5 }); tag.show(!out); });
        keep.forEach((b) => b.to({ glow: out ? 1.05 : 0.6 }, { delay: 0.3, speed: 4 }));
      },
    };
  },
};

export const three = {
  size: [7.4, 2.6, 4.8],
  camera: { yaw: 0.34, pitch: 0.52, zoom: 1.08, y: -0.02 },
  start(s) {
    const home = { x: -2.6, z: 0, y: 0 }, away = { x: 1.6, z: 0, y: 0.1 };
    const slot = s.box({ ...home, w: 1.7, h: 1.6, d: 1.7, color: DONE, ghost: 1, fade: 0.7 }), copy = s.box({ ...home, w: 1.5, h: 1.45, d: 1.5, color: DONE, glow: 0.7 });
    void slot;
    const hours = Array.from({ length: 24 }, (_, i) => { const a = (i / 24) * Math.PI * 2; return s.box({ x: away.x + Math.sin(a) * 2.1, z: Math.cos(a) * 2.1, w: 0.26, h: 0.26, d: 0.26, color: WORK, glow: 0.1 }); });
    const tag = s.label('');
    let was = '';
    return {
      frame(time) {
        const t = s.calm ? 4 : time % 10, held = t > 1.6 && t < 8, left = held ? 24 - Math.floor(((t - 1.6) / 6.4) * 15) : 24, now = `${held}${left}`;
        if (now === was) return;
        was = now;
        copy.to({ ...(held ? away : home), glow: held ? 0.95 : 0.7 }, { speed: 4 });
        hours.forEach((h, i) => h.to({ glow: held && i < left ? 1.1 : 0.08, h: held && i < left ? 0.42 : 0.2 }, { speed: 9 }));
        tag.move(held ? { ...away, y: 2.7 } : { ...home, y: 2.1 }).text(held ? `On hold, ${left} hours left` : 'A finished copy').el.className = held ? 'is-lit' : '';
      },
    };
  },
};

// Each answer is a rule in disk_os/, held by the test named beside it.
const ASKED = [
  ['node_modules', 'Cleared', 'Git tracks nothing in it, and an install brings it back.', BUILT], // test_06_hibernate_dirty_lane_keeps_edits_and_env
  ['.env', 'Kept', 'Git ignores it, so nothing could bring it back.', WORK], // test_06, test_03_04_deep_ignored_env_and_sqlite_block_quarantine
  ['Unsaved edits', 'Kept', 'The build folders around them go. The edits stay.', WORK], // test_06
  ['A build folder in git', 'Kept', 'The name says junk, but git tracks files inside it.', WORK], // test_05_hibernate_preserves_tracked_quoted_nested_and_l0
  ['A copy in use', 'Kept', 'An agent is still working there.', WORK], // test_09_to_12_multi_owner_leases_token_only_and_fence
  ['A finished copy', 'Can be held 24 hours', 'Nothing unsaved, and already pushed. One command puts it back.', DONE], // test_18_to_21_quarantine_hold_tamper_race_and_crash
];

const FOLDED = { y: 0.3, w: 0.2, h: 0.1, d: 0.2 };

export const play = {
  size: [12.4, 3.6, 5.4],
  camera: (aspect, wide) => (aspect < 1.2 ? { yaw: 0.5, pitch: 0.5, zoom: 1.16, y: 0.06, size: [8.4, 3.6, 8] } : { yaw: 0.28, pitch: 0.36, zoom: wide < 1000 ? 1.12 : 1.22, y: 0.05 }),
  start(s) {
    const say = s.say(), narrow = document.documentElement.clientWidth < 700;
    const spots = ASKED.map(([name], i) => {
      const at = narrow ? { x: ((i % 2) - 0.5) * 4, z: (Math.floor(i / 2) - 1) * 2.9 } : { x: (i - 2.5) * 2.1, z: Math.abs(i - 2.5) * 0.35 - 0.6 };
      s.box({ ...at, w: 1.6, h: 0.16, d: 1.6, color: '#8d94a3', glow: 0.05, about: i });
      const shape = { y: 0.24, w: 1.15, h: [1.5, 0.5, 0.8, 1.2, 1.35, 1.35][i], d: 1.15 };
      const b = s.box({ ...at, ...shape, color: ASKED[i][3], glow: 0.34, about: i });
      return { at, shape, b, shield: s.box({ ...at, ...FOLDED, color: WORK, ghost: 1, fade: 0, pick: false }), tag: s.label(name, { x: at.x, y: shape.h + 0.62, z: at.z, cls: 'is-dim' }) };
    });
    const pick = (i, loud = true) => {
      spots.forEach((p, k) => {
        const on = k === i, [, answer, , color] = ASKED[k];
        const cleared = on && answer === 'Cleared', hold = on && color === DONE;
        p.b.to({ ...p.shape, color, glow: on ? 1.1 : 0.34, fade: cleared ? 0 : 1, y: cleared ? 2.6 : hold ? 0.42 : 0.24, ...(cleared ? { w: 0.3, d: 0.3, h: 0.3 } : {}) }, { speed: cleared ? 2.4 : 6 });
        p.shield.to(on && !cleared ? { y: 0.2, w: 1.42, h: p.shape.h + 0.3, d: 1.42, fade: 1.3, color } : { ...FOLDED, fade: 0, color }, { speed: 6 });
        p.tag.el.className = on ? 'is-lit' : 'is-dim';
        if (narrow) p.tag.show(on);
        keys[k].setAttribute('aria-pressed', on);
      });
      say(ASKED[i][1], ASKED[i][2], loud);
    };
    const keys = ASKED.map(([name], i) => s.button(name, () => pick(i)));
    pick(1, false);
    return { hover(b) { spots.forEach((p, i) => { if (p.tag.el.className !== 'is-lit') p.tag.el.classList.toggle('is-dim', b?.about !== i); }); }, tap(b) { pick(b.about); } };
  },
};
