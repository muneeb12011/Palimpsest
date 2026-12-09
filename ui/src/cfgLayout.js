// Layered (Sugiyama-style) layout for a control-flow graph.
//   1. DFS from the entry classifies back edges (loop edges), which are removed for ranking and drawn as side loops.
//   2. Rank = longest path over forward edges. Edges spanning several ranks are split with dummy nodes so they route between boxes.
//   3. Order within ranks by barycentre sweeps; x by iterative relaxation toward neighbours with a minimum gap.
export const NODE_W = 244;
export const DUMMY_W = 12;
const GAP_X = 38;
const GAP_Y = 64;
const MAX_LINES = 10;

export function nodeHeight(b) {
  const n = Math.min(b.insns.length, MAX_LINES);
  return 34 + n * 16 + (b.insns.length > MAX_LINES ? 18 : 0) + 10;
}

export function layoutCfg(blocks, entry) {
  const byAddr = new Map(blocks.map((b) => [b.start, b]));
  const out = new Map(blocks.map((b) => [b.start, b.succs.filter(([t]) => byAddr.has(t)).map(([t, kind]) => ({ to: t, kind }))]));

  // --- 1. DFS (iterative): reverse postorder + back edges
  const state = new Map(); // 1 = on stack, 2 = done
  const post = [];
  const back = new Set();
  const roots = [entry, ...blocks.map((b) => b.start)];
  for (const r of roots) {
    if (!byAddr.has(r) || state.has(r)) continue;
    const stack = [[r, 0]];
    state.set(r, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const [n, i] = top;
      const edges = out.get(n);
      if (i < edges.length) {
        top[1]++;
        const t = edges[i].to;
        if (!state.has(t)) { state.set(t, 1); stack.push([t, 0]); }
        else if (state.get(t) === 1) back.add(`${n}>${t}`);
      } else { state.set(n, 2); post.push(n); stack.pop(); }
    }
  }
  const rpo = post.reverse();
  const disc = new Map(rpo.map((n, i) => [n, i]));

  // --- 2. ranks over forward edges
  const rank = new Map(rpo.map((n) => [n, 0]));
  const fwd = [];
  const backEdges = [];
  for (const n of rpo) {
    for (const e of out.get(n)) {
      const key = `${n}>${e.to}`;
      if (back.has(key) || n === e.to) backEdges.push({ from: n, to: e.to, kind: e.kind, loop: true });
      else { fwd.push({ from: n, to: e.to, kind: e.kind }); }
    }
  }
  for (const n of rpo) for (const e of fwd) if (e.from === n) rank.set(e.to, Math.max(rank.get(e.to), rank.get(n) + 1));

  // --- dummy nodes for long edges
  const nodes = new Map(); // id -> {id, w, h, layer, dummy}
  for (const n of rpo) nodes.set(n, { id: n, w: NODE_W, h: nodeHeight(byAddr.get(n)), layer: rank.get(n), dummy: false });
  const chains = [];
  let dcount = 0;
  for (const e of fwd) {
    const a = rank.get(e.from), b = rank.get(e.to);
    const ids = [e.from];
    for (let l = a + 1; l < b; l++) {
      const id = `d${dcount++}`;
      nodes.set(id, { id, w: DUMMY_W, h: 0, layer: l, dummy: true });
      ids.push(id);
    }
    ids.push(e.to);
    chains.push({ ...e, ids });
  }
  const nLayers = Math.max(0, ...[...nodes.values()].map((n) => n.layer)) + 1;
  const layers = Array.from({ length: nLayers }, () => []);
  const sortKey = (id) => (typeof id === "number" ? disc.get(id) : 1e9 + Number(String(id).slice(1)));
  for (const n of [...nodes.values()].sort((x, y) => sortKey(x.id) - sortKey(y.id))) layers[n.layer].push(n.id);

  const up = new Map(), down = new Map();
  for (const id of nodes.keys()) { up.set(id, []); down.set(id, []); }
  for (const c of chains) for (let i = 0; i + 1 < c.ids.length; i++) { down.get(c.ids[i]).push(c.ids[i + 1]); up.get(c.ids[i + 1]).push(c.ids[i]); }

  // --- 3. crossing reduction: barycentre sweeps
  const pos = new Map();
  const reindex = () => layers.forEach((L) => L.forEach((id, i) => pos.set(id, i)));
  reindex();
  const sweep = (L, neigh) => {
    const bary = new Map();
    L.forEach((id, i) => {
      const ns = neigh.get(id);
      bary.set(id, ns.length ? ns.reduce((s, x) => s + pos.get(x), 0) / ns.length : i);
    });
    L.sort((a, b) => bary.get(a) - bary.get(b) || pos.get(a) - pos.get(b));
    L.forEach((id, i) => pos.set(id, i));
  };
  for (let it = 0; it < 8; it++) {
    if (it % 2 === 0) for (let l = 1; l < nLayers; l++) sweep(layers[l], up);
    else for (let l = nLayers - 2; l >= 0; l--) sweep(layers[l], down);
  }

  // --- 4. coordinates
  const x = new Map(); // centre x
  const place = (L, desired) => {
    const xs = L.map((id, i) => desired[i]);
    for (let i = 1; i < L.length; i++) {
      const min = xs[i - 1] + nodes.get(L[i - 1]).w / 2 + GAP_X + nodes.get(L[i]).w / 2;
      if (xs[i] < min) xs[i] = min;
    }
    // pull the layer back toward its desired centre of mass
    const shift = L.length ? (desired.reduce((s, v) => s + v, 0) - xs.reduce((s, v) => s + v, 0)) / L.length : 0;
    L.forEach((id, i) => x.set(id, xs[i] + shift));
  };
  layers.forEach((L) => {
    let cur = 0;
    L.forEach((id) => { x.set(id, cur + nodes.get(id).w / 2); cur += nodes.get(id).w + GAP_X; });
  });
  for (let it = 0; it < 10; it++) {
    const downPass = it % 2 === 0;
    const order = downPass ? [...layers.keys()] : [...layers.keys()].reverse();
    for (const l of order) {
      const L = layers[l];
      const neigh = downPass ? up : down;
      const desired = L.map((id) => { const ns = neigh.get(id); return ns.length ? ns.reduce((s, n) => s + x.get(n), 0) / ns.length : x.get(id); });
      place(L, desired);
    }
  }
  // y by layer
  const y = new Map();
  let cy = 0;
  const layerTop = [], layerH = [];
  layers.forEach((L, l) => {
    const h = Math.max(0, ...L.map((id) => nodes.get(id).h));
    layerTop[l] = cy; layerH[l] = h;
    L.forEach((id) => y.set(id, cy));
    cy += h + GAP_Y;
  });

  // normalise to positive coordinates
  let minX = Infinity, maxX = -Infinity;
  for (const [id, n] of nodes) { minX = Math.min(minX, x.get(id) - n.w / 2); maxX = Math.max(maxX, x.get(id) + n.w / 2); }
  const PAD = 40;
  const ox = PAD - minX;

  const placed = new Map();
  for (const [id, n] of nodes) if (!n.dummy) placed.set(id, { x: x.get(id) - n.w / 2 + ox, y: y.get(id) + PAD, w: n.w, h: n.h, cx: x.get(id) + ox });

  // --- 5. edge routes with spread ports
  const outCount = new Map(), inCount = new Map();
  for (const c of chains) { outCount.set(c.from, (outCount.get(c.from) || 0) + 1); inCount.set(c.to, (inCount.get(c.to) || 0) + 1); }
  const outIdx = new Map(), inIdx = new Map();
  const spread = (k, i) => (k <= 1 ? 0 : (i - (k - 1) / 2) * Math.min(34, (NODE_W - 40) / (k - 1)));
  // order outgoing ports left-to-right by target position so edges don't cross at the source
  const sortedChains = [...chains].sort((a, b) => (x.get(a.ids[1]) - x.get(b.ids[1])) || 0);
  const edges = [];
  for (const c of sortedChains) {
    const s = placed.get(c.from), t = placed.get(c.to);
    const oi = outIdx.get(c.from) || 0; outIdx.set(c.from, oi + 1);
    const ii = inIdx.get(c.to) || 0; inIdx.set(c.to, ii + 1);
    const pts = [{ x: s.cx + spread(outCount.get(c.from), oi), y: s.y + s.h }];
    for (let i = 1; i < c.ids.length - 1; i++) {
      const id = c.ids[i], l = nodes.get(id).layer;
      pts.push({ x: x.get(id) + ox, y: layerTop[l] + PAD + layerH[l] / 2 });
    }
    pts.push({ x: t.cx + spread(inCount.get(c.to), ii), y: t.y });
    edges.push({ from: c.from, to: c.to, kind: c.kind, d: smooth(pts), loop: false });
  }
  let loopX = maxX + ox + 24;
  let maxRight = maxX + ox;
  backEdges.forEach((e, i) => {
    const s = placed.get(e.from), t = placed.get(e.to);
    const right = Math.max(s.x + s.w, t.x + t.w) + 22 + (i % 6) * 9;
    maxRight = Math.max(maxRight, right);
    const sy = s.y + s.h / 2, ty = t.y + 22;
    const d = e.from === e.to
      ? `M${s.x + s.w},${s.y + s.h - 14} C${right + 18},${s.y + s.h + 10} ${right + 18},${s.y - 10} ${s.x + s.w},${s.y + 14}`
      : `M${s.x + s.w},${sy} C${right},${sy} ${right},${ty} ${t.x + t.w},${ty}`;
    edges.push({ from: e.from, to: e.to, kind: e.kind, d, loop: true });
  });
  return { nodes: placed, edges, width: maxRight + PAD + 20, height: cy - GAP_Y + PAD * 2, back: backEdges };
}

function smooth(pts) {
  let d = `M${pts[0].x},${pts[0].y}`;
  for (let i = 1; i < pts.length; i++) {
    const a = pts[i - 1], b = pts[i];
    const my = (a.y + b.y) / 2;
    d += ` C${a.x},${my} ${b.x},${my} ${b.x},${b.y}`;
  }
  return d;
}
