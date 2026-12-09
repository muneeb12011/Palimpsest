import { useEffect, useState } from "react";
import { Empty, Glass, Icon, Meter, PanelTitle, Pill } from "./ui.jsx";
import { api, hexRaw } from "./util.js";

export default function Compare({ sid, sessions, upload }) {
  const others = sessions.filter((s) => s.id !== sid);
  const [other, setOther] = useState(others[0]?.id ?? null);
  const [res, setRes] = useState(null);
  const [err, setErr] = useState(null);
  useEffect(() => { if (!others.some((s) => s.id === other)) setOther(others[0]?.id ?? null); }, [sessions, sid]); // eslint-disable-line
  useEffect(() => {
    if (!other) { setRes(null); return; }
    let live = true;
    setErr(null); setRes(null);
    api(`/api/diff?a=${sid}&b=${other}`).then((d) => live && setRes(d)).catch((e) => live && setErr(e.message));
    return () => { live = false; };
  }, [sid, other]);

  if (!others.length) {
    return (
      <Glass className="note">
        <h2>Compare two builds</h2>
        <p>Load a second binary — a patched version, a different optimisation level, or a rebuilt sample — and Palimpsest matches functions by name, by structural fingerprint, and by instruction similarity.</p>
        <label className="primary file"><Icon name="upload" /> Choose a second binary<input type="file" hidden onChange={(e) => upload([...e.target.files])} /></label>
      </Glass>
    );
  }
  const total = res ? res.identical.length + res.changed.length + res.only_a.length + res.only_b.length : 0;
  const seg = res ? [["Identical", res.identical.length, "teal"], ["Changed", res.changed.length, "amber"], ["Only in A", res.only_a.length, "rose"], ["Only in B", res.only_b.length, "violet"]] : [];
  return (
    <div className="grid">
      <Glass className="span-12">
        <PanelTitle aside={<label className="select">Compare with <select value={other ?? ""} onChange={(e) => setOther(e.target.value)}>{others.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>}>Function-level diff</PanelTitle>
        {err && <p className="dim">{err}</p>}
        {res && (
          <>
            <div className="diffbar" role="img" aria-label="Proportion of identical, changed and unmatched functions">
              {seg.map(([k, v, t]) => v > 0 && <i key={k} className={`tone-${t}`} style={{ flexGrow: v }} title={`${k}: ${v}`} />)}
            </div>
            <div className="kpis">{seg.map(([k, v, t]) => <div className="kpi" key={k}><b className={`c-${t}`}>{v}</b><span>{k}</span></div>)}<div className="kpi"><b>{total}</b><span>Functions</span></div></div>
          </>
        )}
      </Glass>
      {res && res.changed.length > 0 && (
        <Glass className="span-12">
          <PanelTitle aside={<span className="dim">least similar first</span>}>Changed functions</PanelTitle>
          <ul className="difflist">
            {res.changed.map((m, i) => (
              <li key={i}>
                <b>{m.a}</b><span className="dim">→</span><b>{m.b}</b><Pill>{m.how}</Pill>
                <Meter value={m.similarity} max={1} tone={m.similarity > 0.8 ? "teal" : m.similarity > 0.55 ? "amber" : "rose"} label="similarity" />
                <em className="mono">{Math.round(m.similarity * 100)}% · blocks {m.blocks[0]}→{m.blocks[1]} · {m.size[0]}→{m.size[1]} B</em>
              </li>
            ))}
          </ul>
        </Glass>
      )}
      {res && (res.only_a.length > 0 || res.only_b.length > 0) && (
        <>
          <Glass className="span-6"><PanelTitle>Only in A</PanelTitle>{res.only_a.length === 0 ? <Empty>none</Empty> : <ul className="reflist">{res.only_a.map((f) => <li key={f.addr}><span className="mono">{hexRaw(f.addr)}</span><b>{f.name}</b><span className="dim">{f.blocks} blocks</span></li>)}</ul>}</Glass>
          <Glass className="span-6"><PanelTitle>Only in B</PanelTitle>{res.only_b.length === 0 ? <Empty>none</Empty> : <ul className="reflist">{res.only_b.map((f) => <li key={f.addr}><span className="mono">{hexRaw(f.addr)}</span><b>{f.name}</b><span className="dim">{f.blocks} blocks</span></li>)}</ul>}</Glass>
        </>
      )}
    </div>
  );
}
