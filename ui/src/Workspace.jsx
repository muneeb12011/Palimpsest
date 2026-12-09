import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY } from "d3-force";
import Cfg from "./Cfg.jsx";
import { Empty, Glass, Icon, Pill } from "./ui.jsx";
import { api, fromHex, hex, hexRaw, mnClass } from "./util.js";

const TABS = [["cfg", "Control flow"], ["listing", "Listing"], ["calls", "Call graph"], ["xrefs", "References"]];

export default function Workspace({ report: r, sid, fnAddr, setFnAddr, openFn }) {
  const [fn, setFn] = useState(null);
  const [err, setErr] = useState(null);
  const [tab, setTab] = useState("cfg");
  const [sel, setSel] = useState(null);
  const [pickerOpen, setPickerOpen] = useState(false);

  const funcs = r.functions || [];
  const dflt = useMemo(() => {
    const byName = (n) => funcs.find((f) => f.name === n);
    return fromHex((byName("main") || [...funcs].sort((a, b) => b.complexity - a.complexity)[0])?.addr || "0");
  }, [funcs, r]);
  const addr = fnAddr ?? (funcs.length ? dflt : null);

  useEffect(() => {
    if (addr == null) return;
    let live = true;
    setErr(null);
    api(`/api/s/${sid}/fn/${hexRaw(addr)}`).then((d) => { if (live) { setFn(d); setSel(d.addr); } }).catch((e) => live && setErr(e.message));
    return () => { live = false; };
  }, [sid, addr]);

  const labelOf = useCallback((a) => (fn && a === fn.addr ? fn.name : `${hexRaw(a)}`), [fn]);
  if (!r.functions) return <Glass className="note"><h2>Disassembly unavailable</h2><p>{r.warnings[r.warnings.length - 1]}</p></Glass>;
  if (err) return <Glass className="note"><h2>Could not load function</h2><p>{err}</p></Glass>;
  if (!fn) return <Glass className="note"><span className="spinner" /> Loading…</Glass>;

  const block = fn.blocks.find((b) => b.start === sel);
  return (
    <div className="workspace">
      <Glass className="ws-head">
        <div className="ws-title">
          <button className="picker-btn" onClick={() => setPickerOpen(true)} aria-label="Switch function"><Icon name="search" size={15} /></button>
          <div>
            <p className="eyebrow mono">{hex(fn.addr)} · {fn.size} bytes · found by {fn.source}</p>
            <h1>{fn.name}</h1>
          </div>
        </div>
        <div className="ws-stats">
          <div><b>{fn.blocks.length}</b><span>blocks</span></div>
          <div><b>{fn.complexity}</b><span>complexity</span></div>
          <div><b>{fn.loops.length}</b><span>loops</span></div>
          <div><b>{Object.keys(fn.switches).length}</b><span>switches</span></div>
          <div><b>{fn.callers.length}</b><span>callers</span></div>
          <div><b>{fn.callees.length}</b><span>calls</span></div>
        </div>
        <div className="seg-ctl tabs2" role="tablist">
          {TABS.map(([k, t]) => <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{t}</button>)}
        </div>
      </Glass>
      {fn.anomalies.length > 0 && <div className="toast warn" role="status"><Icon name="alert" size={15} />{fn.anomalies.slice(0, 3).join(" · ")}{fn.anomalies.length > 3 && ` (+${fn.anomalies.length - 3})`}</div>}

      {tab === "cfg" && (
        <div className="ws-split">
          <Glass className="cfg-panel" tilt={false}><Cfg fn={fn} selected={sel} onSelect={setSel} labelOf={labelOf} /></Glass>
          <BlockPanel fn={fn} block={block} openFn={openFn} funcs={funcs} />
        </div>
      )}
      {tab === "listing" && <Listing sid={sid} fn={fn} funcs={funcs} openFn={openFn} />}
      {tab === "calls" && <CallGraph sid={sid} fn={fn} openFn={openFn} />}
      {tab === "xrefs" && <Refs fn={fn} openFn={openFn} />}
      {pickerOpen && <Picker funcs={funcs} onClose={() => setPickerOpen(false)} onPick={(a) => { setPickerOpen(false); setFnAddr(a); setTab("cfg"); }} />}
    </div>
  );
}

function Picker({ funcs, onClose, onPick }) {
  const [q, setQ] = useState("");
  const ref = useRef(null);
  useEffect(() => { ref.current?.focus(); const k = (e) => e.key === "Escape" && onClose(); addEventListener("keydown", k); return () => removeEventListener("keydown", k); }, [onClose]);
  const list = useMemo(() => {
    const ql = q.toLowerCase();
    return funcs.filter((f) => !ql || f.name.toLowerCase().includes(ql) || f.addr.includes(ql)).slice(0, 60);
  }, [funcs, q]);
  return (
    <div className="veil" onClick={onClose}>
      <Glass className="picker" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Go to function">
        <label className="search big"><Icon name="search" size={18} /><input ref={ref} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Go to function…" onKeyDown={(e) => e.key === "Enter" && list[0] && onPick(fromHex(list[0].addr))} /></label>
        <ul>{list.map((f) => <li key={f.addr}><button onClick={() => onPick(fromHex(f.addr))}><b>{f.name}</b><span className="mono dim">{f.addr}</span><em>cc {f.complexity}</em></button></li>)}</ul>
      </Glass>
    </div>
  );
}

function BlockPanel({ fn, block, openFn, funcs }) {
  if (!block) return <Glass className="block-panel"><Empty>Select a block</Empty></Glass>;
  const header = fn.loops.find((l) => l.header === block.start);
  const inLoops = fn.loops.filter((l) => l.body.includes(block.start));
  const known = new Map(funcs.map((f) => [fromHex(f.addr), f]));
  return (
    <Glass className="block-panel" tilt={false}>
      <p className="eyebrow mono">block</p>
      <h3 className="mono">{hexRaw(block.start)}–{hexRaw(block.end)}</h3>
      <div className="chips">
        {block.start === fn.addr && <Pill tone="amber">entry</Pill>}
        {header && <Pill tone="amber">loop header · {header.body.length} blocks</Pill>}
        {inLoops.length > 0 && !header && <Pill>in {inLoops.length} loop{inLoops.length > 1 ? "s" : ""}</Pill>}
        {block.succs.length === 0 && <Pill tone="warn">exit</Pill>}
        {block.idom != null && block.idom !== block.start && <Pill>idom {hexRaw(block.idom)}</Pill>}
      </div>
      <div className="listing mini">
        {block.insns.map((i) => (
          <div key={i.addr} className="lrow">
            <span className="la mono">{hexRaw(i.addr)}</span>
            <span className={`lt mn-${mnClass(i.mn)}`}>{i.text}</span>
            {i.note && <span className="ln mono">; {i.note}</span>}
          </div>
        ))}
      </div>
      <p className="eyebrow mono">successors</p>
      <ul className="succ">
        {block.succs.map(([t, k]) => <li key={t + k}><Pill tone={k === "taken" ? "teal" : k === "fall" ? "rose" : k === "switch" ? "violet" : "blue"}>{k}</Pill><span className="mono">{hexRaw(t)}</span></li>)}
        {block.succs.length === 0 && <li className="dim">none — control leaves the function</li>}
      </ul>
      {block.insns.some((i) => i.flow === "call" && known.has(i.target)) && (
        <>
          <p className="eyebrow mono">calls from this block</p>
          <ul className="succ">
            {block.insns.filter((i) => i.flow === "call" && known.has(i.target)).map((i) => (
              <li key={i.addr}><button className="link" onClick={() => openFn(i.target)}>{known.get(i.target).name}</button></li>
            ))}
          </ul>
        </>
      )}
    </Glass>
  );
}

function Listing({ fn, funcs, openFn }) {
  const known = useMemo(() => new Map(funcs.map((f) => [fromHex(f.addr), f])), [funcs]);
  const loopHdr = new Set(fn.loops.map((l) => l.header));
  return (
    <Glass className="listing-panel" tilt={false}>
      <div className="listing">
        {fn.blocks.map((b) => (
          <div key={b.start} className="lblock">
            <div className="lhead mono">.L{hexRaw(b.start)}{b.start === fn.addr ? "  ; entry" : ""}{loopHdr.has(b.start) ? "  ; loop header" : ""}</div>
            {b.insns.map((i) => (
              <div key={i.addr} className="lrow">
                <span className="la mono">{hexRaw(i.addr)}</span>
                <span className="lb mono">{i.bytes.replace(/(..)/g, "$1 ").trim()}</span>
                <span className={`lt mn-${mnClass(i.mn)}`}>
                  {i.target != null && known.has(i.target) && i.flow === "call"
                    ? <>{i.mn} <button className="link" onClick={() => openFn(i.target)}>{known.get(i.target).name}</button></>
                    : i.text}
                </span>
                {i.note && <span className="ln mono">; {i.note}</span>}
              </div>
            ))}
          </div>
        ))}
      </div>
    </Glass>
  );
}

function Refs({ fn, openFn }) {
  return (
    <div className="two">
      <Glass tilt={false}>
        <h3>Referenced by <span className="dim">({fn.callers.length})</span></h3>
        {fn.callers.length === 0 && <Empty>No recovered callers — an entry point, exported symbol, or reached through a pointer.</Empty>}
        <ul className="reflist">{fn.callers.map((c) => <li key={c.site + c.kind}><Pill tone="teal">{c.kind}</Pill><span className="mono">{hexRaw(c.site)}</span><span>in {c.function}</span></li>)}</ul>
      </Glass>
      <Glass tilt={false}>
        <h3>Calls <span className="dim">({fn.callees.length})</span></h3>
        <ul className="reflist">
          {fn.callees.map((c, i) => (
            <li key={i}><Pill tone={c.kind === "tail" ? "violet" : c.kind === "call" ? "teal" : "amber"}>{c.kind}</Pill><span className="mono">{hexRaw(c.site)}</span>
              {c.target ? <button className="link" onClick={() => openFn(c.target)}>{c.name}</button> : <span>{c.name || "indirect target"}</span>}</li>
          ))}
        </ul>
      </Glass>
    </div>
  );
}

function CallGraph({ sid, fn, openFn }) {
  const [depth, setDepth] = useState(2);
  const [g, setG] = useState(null);
  useEffect(() => {
    let live = true;
    api(`/api/s/${sid}/callgraph/${hexRaw(fn.addr)}?depth=${depth}`).then((d) => live && setG(d));
    return () => { live = false; };
  }, [sid, fn.addr, depth]);

  const layout = useMemo(() => {
    if (!g) return null;
    const nodes = g.nodes.map((n) => ({ ...n }));   // d3 seeds positions deterministically (phyllotaxis)
    const idx = new Map(nodes.map((n) => [n.id, n]));
    const links = g.edges.map((e) => ({ source: idx.get(e.from), target: idx.get(e.to) }));
    const sim = forceSimulation(nodes)
      .force("link", forceLink(links).distance(120).strength(0.5))
      .force("charge", forceManyBody().strength(-520))
      .force("collide", forceCollide(52))
      .force("x", forceX(0).strength(0.04)).force("y", forceY(0).strength(0.05))
      .stop();
    for (let i = 0; i < 320; i++) sim.tick();
    const xs = nodes.map((n) => n.x), ys = nodes.map((n) => n.y);
    const minX = Math.min(...xs) - 90, maxX = Math.max(...xs) + 90, minY = Math.min(...ys) - 40, maxY = Math.max(...ys) + 40;
    return { nodes, links, box: [minX, minY, maxX - minX, maxY - minY] };
  }, [g]);

  if (!layout) return <Glass className="note"><span className="spinner" /> Building graph…</Glass>;
  return (
    <Glass className="cg-panel" tilt={false}>
      <div className="toolbar">
        <div className="seg-ctl" role="group" aria-label="Depth">{[1, 2, 3].map((d) => <button key={d} className={depth === d ? "on" : ""} onClick={() => setDepth(d)}>{d} hop{d > 1 ? "s" : ""}</button>)}</div>
        <span className="dim mono">{layout.nodes.length} functions · {layout.links.length} calls{g.truncated ? " · truncated" : ""} · click a node to re-centre</span>
      </div>
      <svg className="cg" viewBox={layout.box.join(" ")} preserveAspectRatio="xMidYMid meet">
        <defs>
          <marker id="cga" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,1 L9,5 L0,9z" style={{ fill: "var(--ink3)" }} /></marker>
          <marker id="cgh" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,1 L9,5 L0,9z" style={{ fill: "var(--amber)" }} /></marker>
        </defs>
        {layout.links.map((l, i) => {
          const dx = l.target.x - l.source.x, dy = l.target.y - l.source.y, len = Math.hypot(dx, dy) || 1;
          const ux = dx / len, uy = dy / len;
          return <line key={i} x1={l.source.x + ux * 20} y1={l.source.y + uy * 20} x2={l.target.x - ux * 24} y2={l.target.y - uy * 24} className={`cg-edge ${l.source.id === fn.addr || l.target.id === fn.addr ? "hot" : ""}`} markerEnd={l.source.id === fn.addr || l.target.id === fn.addr ? "url(#cgh)" : "url(#cga)"} />;
        })}
        {layout.nodes.map((n) => {
          const rad = 14 + Math.min(14, Math.sqrt(n.complexity) * 2.2);
          const root = n.id === fn.addr;
          return (
            <g key={n.id} transform={`translate(${n.x},${n.y})`} className={`cg-node ${root ? "root" : ""} ${n.thunk ? "thunk" : ""}`} onClick={() => !n.thunk && openFn(n.id)} tabIndex={0}
              onKeyDown={(e) => e.key === "Enter" && !n.thunk && openFn(n.id)} role="button" aria-label={n.name}>
              <circle r={rad} /><text y={rad + 15} textAnchor="middle">{n.name.length > 26 ? n.name.slice(0, 25) + "…" : n.name}</text>
            </g>
          );
        })}
      </svg>
    </Glass>
  );
}
