import { useMemo, useState } from "react";
import { Empty, Glass, Icon, Pill } from "./ui.jsx";

export default function Imports({ report: r }) {
  const [q, setQ] = useState("");
  const ql = q.toLowerCase();
  const groups = useMemo(() => {
    const m = new Map();
    r.imports.filter((i) => !ql || i.name.toLowerCase().includes(ql) || i.library.toLowerCase().includes(ql)).forEach((i) => {
      const k = i.library || "(dynamic linker)";
      if (!m.has(k)) m.set(k, []);
      m.get(k).push(i);
    });
    return [...m.entries()].sort((a, b) => b[1].length - a[1].length);
  }, [r, ql]);
  const suspicious = new Set(r.capabilities.flatMap((c) => c.evidence));
  const exports = r.exports.filter((e) => !ql || e.name.toLowerCase().includes(ql));
  return (
    <div className="two imp">
      <Glass tilt={false}>
        <div className="toolbar"><label className="search"><Icon name="search" size={16} /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter imports and exports" aria-label="Filter" /></label>
          <span className="count mono">{r.imports.length} imports</span></div>
        {groups.length === 0 && <Empty>Nothing imported.</Empty>}
        {groups.map(([lib, list]) => (
          <details key={lib} open={groups.length < 4 || !!q}>
            <summary><b>{lib}</b><Pill>{list.length}</Pill></summary>
            <ul className="implist">{list.map((i) => <li key={i.name + i.slot} className={suspicious.has(i.name.replace(/(A|W|Ex)$/, "")) || suspicious.has(i.name) ? "flag" : ""}><span>{i.name}</span><i className="mono">{i.slot}</i></li>)}</ul>
          </details>
        ))}
      </Glass>
      <Glass tilt={false}>
        <h3>Exports <span className="dim">({r.exports.length})</span></h3>
        {exports.length === 0 && <Empty>No exports.</Empty>}
        <ul className="implist">{exports.slice(0, 400).map((e) => <li key={e.name + e.addr}><span>{e.name}</span><i className="mono">{e.forwarder ? `→ ${e.forwarder}` : e.addr}</i></li>)}</ul>
      </Glass>
    </div>
  );
}
