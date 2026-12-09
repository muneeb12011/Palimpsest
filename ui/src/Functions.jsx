import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Glass, Icon, Meter, Pill } from "./ui.jsx";
import { fromHex } from "./util.js";

const ROW = 44;
const OVERSCAN = 8;
const SORTS = {
  complexity: (a, b) => b.complexity - a.complexity,
  size: (a, b) => b.size - a.size,
  callers: (a, b) => b.callers - a.callers,
  address: (a, b) => fromHex(a.addr) - fromHex(b.addr),
  name: (a, b) => a.name.localeCompare(b.name),
};

const Row = memo(function Row({ f, top, maxSize, maxCC, onOpen }) {
  return (
    <button className="trow" style={{ top, height: ROW }} onClick={() => onOpen(fromHex(f.addr))}>
      <span className="nm"><b>{f.name}</b>{f.noreturn && <Pill tone="warn">noreturn</Pill>}{f.switches > 0 && <Pill tone="violet">switch×{f.switches}</Pill>}{f.anomalies.length > 0 && <Pill tone="bad">{f.anomalies.length} anomaly</Pill>}<Pill>{f.source}</Pill></span>
      <span className="mono dim">{f.addr}</span>
      <span className="num"><Meter value={f.size} max={maxSize} tone="teal" label="size" />{f.size}</span>
      <span className="num"><Meter value={f.complexity} max={maxCC} tone="amber" label="complexity" />{f.complexity}</span>
      <span className="num">{f.blocks}</span>
      <span className="num">{f.loops || "·"}</span>
      <span className="num">{f.callers || "·"}</span>
    </button>
  );
});

export default function Functions({ report: r, openFn }) {
  const [q, setQ] = useState("");
  const [sort, setSort] = useState("complexity");
  const [src, setSrc] = useState("all");
  const [onlyLoops, setOnlyLoops] = useState(false);
  // Only the index of the first visible row is state: scrolling inside one row height re-renders nothing,
  // and scroll events are coalesced to one update per frame.
  const [first, setFirst] = useState(0);
  const [vh, setVh] = useState(640);
  const box = useRef(null);
  const frame = useRef(0);

  const sources = useMemo(() => ["all", ...new Set((r.functions || []).map((f) => f.source))], [r]);
  const rows = useMemo(() => {
    const ql = q.trim().toLowerCase();
    return (r.functions || [])
      .filter((f) => (src === "all" || f.source === src) && (!onlyLoops || f.loops > 0) && (!ql || f.name.toLowerCase().includes(ql) || f.addr.includes(ql)))
      .sort(SORTS[sort]);
  }, [r, q, sort, src, onlyLoops]);
  const [maxCC, maxSize] = useMemo(() => rows.reduce((m, f) => [Math.max(m[0], f.complexity), Math.max(m[1], f.size)], [1, 1]), [rows]);

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setVh(el.clientHeight || 640));
    ro.observe(el);
    return () => ro.disconnect();
  }, [r.functions]);
  useEffect(() => () => frame.current && cancelAnimationFrame(frame.current), []);

  const onScroll = useCallback((e) => {
    const el = e.currentTarget;
    if (frame.current) return;
    frame.current = requestAnimationFrame(() => { frame.current = 0; setFirst(Math.floor(el.scrollTop / ROW)); });
  }, []);
  // back to the top whenever the result set changes shape
  useEffect(() => { if (box.current) box.current.scrollTop = 0; setFirst(0); }, [q, sort, src, onlyLoops]);

  if (!r.functions) return <Glass className="note"><h2>Disassembly unavailable</h2><p>{r.warnings[r.warnings.length - 1]}</p></Glass>;

  const start = Math.max(0, first - OVERSCAN);
  const end = Math.min(rows.length, first + Math.ceil(vh / ROW) + OVERSCAN);

  return (
    <Glass className="fn-panel">
      <div className="toolbar">
        <label className="search"><Icon name="search" size={16} /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name or address" aria-label="Search functions" /></label>
        <div className="seg-ctl" role="group" aria-label="Sort by">
          {Object.keys(SORTS).map((k) => <button key={k} className={sort === k ? "on" : ""} onClick={() => setSort(k)}>{k}</button>)}
        </div>
        <div className="seg-ctl" role="group" aria-label="Discovery source">
          {sources.map((s) => <button key={s} className={src === s ? "on" : ""} onClick={() => setSrc(s)}>{s}</button>)}
        </div>
        <button className={`chip-btn ${onlyLoops ? "on" : ""}`} onClick={() => setOnlyLoops((v) => !v)}><Icon name="loop" size={14} /> Loops only</button>
        <span className="count mono">{rows.length.toLocaleString()} of {r.functions.length.toLocaleString()}</span>
      </div>
      <div className="thead"><span>Function</span><span>Address</span><span>Size</span><span>Complexity</span><span>Blocks</span><span>Loops</span><span>Callers</span></div>
      <div className="tbody" ref={box} onScroll={onScroll}>
        <div style={{ height: rows.length * ROW, position: "relative" }}>
          {rows.slice(start, end).map((f, i) => <Row key={f.addr} f={f} top={(start + i) * ROW} maxSize={maxSize} maxCC={maxCC} onOpen={openFn} />)}
        </div>
      </div>
    </Glass>
  );
}