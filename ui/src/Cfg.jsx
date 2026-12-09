import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { layoutCfg } from "./cfgLayout.js";
import { clamp, hexRaw, mnClass } from "./util.js";

const KIND_COLOR = { fall: "var(--e-fall)", taken: "var(--e-taken)", jump: "var(--e-jump)", switch: "var(--e-switch)", loop: "var(--e-loop)" };
const MAX_LINES = 10;
const K_MIN = 0.02, K_MAX = 2.5, LOD_K = 0.3;
const NONE = [];
const kindOf = (e) => (e.loop ? "loop" : e.kind in KIND_COLOR ? e.kind : "jump");

const Block = memo(function Block({ b, p, cls, onEnter, onLeave, onPick, label, isEntry, isHeader, isExit }) {
  return (
    <div
      className={`cfg-node ${cls} ${isEntry ? "k-entry" : ""} ${isHeader ? "k-loop" : ""} ${isExit ? "k-exit" : ""}`}
      style={{ left: p.x, top: p.y, width: p.w, height: p.h }}
      onPointerEnter={() => onEnter(b.start)}
      onPointerLeave={onLeave}
      onClick={() => onPick(b.start)}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && onPick(b.start)}
      aria-label={`block ${hexRaw(b.start)}`}
    >
      <div className="cfg-head">
        <span className="cfg-addr">{label}</span>
        <span className="cfg-badges">
          {isEntry && <em className="b-entry">entry</em>}
          {isHeader && <em className="b-loop">loop</em>}
          {isExit && <em className="b-exit">exit</em>}
        </span>
      </div>
      <div className="cfg-body">
        {b.insns.slice(0, MAX_LINES).map((i) => (
          <div key={i.addr} className={`ins mn-${mnClass(i.mn)}`}>{i.text}</div>
        ))}
        {b.insns.length > MAX_LINES && <div className="ins more">+{b.insns.length - MAX_LINES} more</div>}
      </div>
    </div>
  );
});

// Rendered once per function. Hover and selection never touch these, so a graph with thousands of edges stays idle.
const BaseEdges = memo(function BaseEdges({ edges }) {
  return (
    <g className="edges-base">
      {edges.map((e, i) => {
        const k = kindOf(e);
        return <path key={i} d={e.d} className={`cfg-edge k-${k}`} strokeDasharray={e.loop ? "6 5" : undefined} markerEnd={`url(#ah-${k})`} />;
      })}
    </g>
  );
});

// Only the handful of edges touching the hovered or selected block are drawn here, on top of the dimmed base layer.
const HotEdges = memo(function HotEdges({ edges, list }) {
  return (
    <g className="edges-hot">
      {list.map((i) => {
        const e = edges[i], k = kindOf(e);
        return <path key={i} d={e.d} className={`cfg-edge hot k-${k}`} strokeDasharray={e.loop ? "6 5" : undefined} markerEnd={`url(#ah-${k})`} />;
      })}
    </g>
  );
});

const Nodes = memo(function Nodes({ fn, layout, selected, domChain, body, loopHeaders, labelOf, onEnter, onLeave, onPick }) {
  return fn.blocks.map((b) => {
    const p = layout.nodes.get(b.start);
    if (!p) return null;
    const cls = [
      selected === b.start ? "sel" : "",
      domChain.has(b.start) && selected !== b.start ? "dom" : "",
      body && body.has(b.start) && selected !== b.start ? "inloop" : "",
    ].join(" ");
    return (
      <Block key={b.start} b={b} p={p} cls={cls} onEnter={onEnter} onLeave={onLeave} onPick={onPick}
        label={labelOf(b.start)} isEntry={b.start === fn.addr} isHeader={loopHeaders.has(b.start)} isExit={b.succs.length === 0} />
    );
  });
});

export default function Cfg({ fn, selected, onSelect, labelOf }) {
  const layout = useMemo(() => layoutCfg(fn.blocks, fn.addr), [fn]);
  const byAddr = useMemo(() => new Map(fn.blocks.map((b) => [b.start, b])), [fn]);
  const loopHeaders = useMemo(() => new Set(fn.loops.map((l) => l.header)), [fn]);
  const loopBodies = useMemo(() => {
    const m = new Map();
    fn.loops.forEach((l) => m.set(l.header, new Set(l.body)));
    return m;
  }, [fn]);
  const adj = useMemo(() => {
    const m = new Map();
    layout.edges.forEach((e, i) => { for (const a of e.from === e.to ? [e.from] : [e.from, e.to]) { if (!m.has(a)) m.set(a, []); m.get(a).push(i); } });
    return m;
  }, [layout]);

  const [hover, setHover] = useState(null);
  const wrap = useRef(null);
  const canvas = useRef(null);
  const readout = useRef(null);

  // The viewport lives in a ref and is written straight to the DOM. Panning and zooming never re-render React,
  // which is what keeps a 400-block graph at full frame rate.
  const view = useRef({ x: 0, y: 0, k: 1 });
  const raf = useRef(0);
  const lastK = useRef(null);
  const drag = useRef(null);
  const moved = useRef(false);

  const paint = useCallback(() => {
    raf.current = 0;
    const c = canvas.current, w = wrap.current;
    if (!c || !w) return;
    const { x, y, k } = view.current;
    c.style.transform = `translate3d(${x}px,${y}px,0) scale(${k})`;
    if (lastK.current !== k) {
      lastK.current = k;
      const lod = k < LOD_K;
      const s = lod ? Math.max(k * 2.2, 0.12) : 1;           // keep lines legible when zoomed far out
      c.style.setProperty("--lw", `${1.5 / s}px`);
      c.style.setProperty("--lwh", `${2.6 / s}px`);
      if (w.dataset.lod !== (lod ? "1" : "0")) w.dataset.lod = lod ? "1" : "0";
      if (readout.current) readout.current.textContent = `${Math.round(k * 100)}%`;
    }
  }, []);
  const schedule = useCallback(() => { if (!raf.current) raf.current = requestAnimationFrame(paint); }, [paint]);
  const setView = useCallback((v, now) => {
    view.current = v;
    if (now) { if (raf.current) cancelAnimationFrame(raf.current); paint(); } else schedule();
  }, [paint, schedule]);
  useEffect(() => () => raf.current && cancelAnimationFrame(raf.current), []);

  const fit = useCallback(() => {
    const el = wrap.current;
    if (!el) return;
    const { width, height } = el.getBoundingClientRect();
    const k = clamp(Math.min(width / layout.width, height / layout.height, 1), K_MIN, 1);
    setView({ k, x: (width - layout.width * k) / 2, y: Math.max(12, Math.min(24, (height - layout.height * k) / 2)) });
  }, [layout, setView]);
  // open at a readable scale, centred on the entry block; "fit" shows the whole graph
  const home = useCallback(() => {
    const el = wrap.current;
    if (!el) return;
    const { width, height } = el.getBoundingClientRect();
    const whole = Math.min(width / layout.width, height / layout.height, 1);
    if (whole >= 0.5) return fit();
    const k = 0.62;
    const p = layout.nodes.get(fn.addr);
    setView({ k, x: width / 2 - (p ? p.cx : layout.width / 2) * k, y: 64 });
  }, [layout, fit, fn.addr, setView]);
  useLayoutEffect(() => { home(); if (raf.current) { cancelAnimationFrame(raf.current); paint(); } }, [home, paint]);

  useEffect(() => {
    const el = wrap.current;
    const onWheel = (e) => {
      e.preventDefault();
      const r = el.getBoundingClientRect();
      const mx = e.clientX - r.left, my = e.clientY - r.top;
      const v = view.current;
      const k = clamp(v.k * Math.exp(-e.deltaY * 0.0015), K_MIN, K_MAX);
      setView({ k, x: mx - ((mx - v.x) / v.k) * k, y: my - ((my - v.y) / v.k) * k });
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [setView]);

  const onDown = (e) => {
    if (e.button !== 0) return;
    const v = view.current;
    drag.current = { x: e.clientX, y: e.clientY, vx: v.x, vy: v.y };
    moved.current = false;
  };
  const onMove = (e) => {
    const d = drag.current;
    if (!d) return;
    const dx = e.clientX - d.x, dy = e.clientY - d.y;
    if (!moved.current && Math.abs(dx) + Math.abs(dy) > 4) { moved.current = true; wrap.current.setPointerCapture?.(e.pointerId); }
    if (moved.current) setView({ ...view.current, x: d.vx + dx, y: d.vy + dy });
  };
  const onUp = () => { drag.current = null; };
  const pick = useCallback((a) => { if (!moved.current) onSelect(a); }, [onSelect]);
  const leave = useCallback(() => setHover(null), []);
  const zoom = (f) => {
    const r = wrap.current.getBoundingClientRect();
    const v = view.current;
    const k = clamp(v.k * f, K_MIN, K_MAX);
    const cx = r.width / 2, cy = r.height / 2;
    setView({ k, x: cx - ((cx - v.x) / v.k) * k, y: cy - ((cy - v.y) / v.k) * k });
  };

  // dominators of the selected block, and the body of a selected loop
  const domChain = useMemo(() => {
    const s = new Set();
    let a = selected;
    while (a != null && byAddr.has(a) && !s.has(a)) { s.add(a); const n = byAddr.get(a).idom; if (n == null || n === a) break; a = n; }
    return s;
  }, [selected, byAddr]);
  const body = selected != null ? loopBodies.get(selected) : null;
  const active = hover ?? selected;
  const hot = (active != null && adj.get(active)) || NONE;

  return (
    <div className="cfg-shell">
      <div className="cfg-tools glass-lite">
        <button onClick={() => zoom(1.25)} aria-label="zoom in">+</button>
        <button onClick={() => zoom(0.8)} aria-label="zoom out">−</button>
        <button onClick={fit} aria-label="fit whole graph">fit</button><button onClick={home} aria-label="back to entry">entry</button>
        <span className="zoom-read" ref={readout}>100%</span>
      </div>
      <div className="cfg-legend glass-lite">
        {[["fall", "fall-through"], ["taken", "taken"], ["jump", "jump"], ["switch", "switch"], ["loop", "loop edge"]].map(([k, t]) => (
          <span key={k}><i style={{ background: KIND_COLOR[k] }} className={k === "loop" ? "dash" : ""} />{t}</span>
        ))}
      </div>
      <div ref={wrap} className="cfg-view" data-lod="0" onPointerDown={onDown} onPointerMove={onMove} onPointerUp={onUp} onPointerCancel={onUp}>
        <div ref={canvas} className={`cfg-canvas ${hover != null ? "hovering" : ""}`} style={{ width: layout.width, height: layout.height }}>
          <svg width={layout.width} height={layout.height} className="cfg-edges">
            <defs>
              {Object.entries(KIND_COLOR).map(([k, c]) => (
                <marker key={k} id={`ah-${k}`} viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                  <path d="M0,1 L9,5 L0,9 z" style={{ fill: c }} />
                </marker>
              ))}
            </defs>
            <BaseEdges edges={layout.edges} />
            <HotEdges edges={layout.edges} list={hot} />
          </svg>
          <Nodes fn={fn} layout={layout} selected={selected} domChain={domChain} body={body} loopHeaders={loopHeaders}
            labelOf={labelOf} onEnter={setHover} onLeave={leave} onPick={pick} />
        </div>
      </div>
    </div>
  );
}