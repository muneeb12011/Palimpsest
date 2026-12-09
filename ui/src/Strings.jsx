import { useEffect, useRef, useState } from "react";
import { Empty, Glass, Icon, Pill } from "./ui.jsx";
import { api, hexRaw } from "./util.js";

const ENCS = ["all", "ascii", "utf16", "stack"];

function mark(text, q) {
  if (!q) return text;
  const i = text.toLowerCase().indexOf(q.toLowerCase());
  if (i < 0) return text;
  return <>{text.slice(0, i)}<mark>{text.slice(i, i + q.length)}</mark>{text.slice(i + q.length)}</>;
}

export default function Strings({ sid, report: r, openFn }) {
  const [q, setQ] = useState("");
  const [enc, setEnc] = useState("all");
  const [data, setData] = useState({ total: 0, items: [] });
  const [loading, setLoading] = useState(true);
  const seq = useRef(0);
  const byName = useRef(new Map((r.functions || []).map((f) => [f.name, f.addr])));

  const load = (offset, append) => {
    const my = ++seq.current;
    setLoading(true);
    api(`/api/s/${sid}/strings?q=${encodeURIComponent(q)}&enc=${enc}&limit=200&offset=${offset}`).then((d) => {
      if (my !== seq.current) return;
      setData((cur) => ({ total: d.total, items: append ? [...cur.items, ...d.items] : d.items }));
      setLoading(false);
    });
  };
  useEffect(() => { const t = setTimeout(() => load(0, false), 140); return () => clearTimeout(t); }, [q, enc, sid]); // eslint-disable-line

  return (
    <Glass className="str-panel" tilt={false}>
      <div className="toolbar">
        <label className="search"><Icon name="search" size={16} /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter strings" aria-label="Filter strings" /></label>
        <div className="seg-ctl" role="group" aria-label="Encoding">{ENCS.map((e) => <button key={e} className={enc === e ? "on" : ""} onClick={() => setEnc(e)}>{e === "stack" ? "stack-built" : e}</button>)}</div>
        <span className="count mono">{data.total.toLocaleString()} strings</span>
      </div>
      <div className="strlist">
        {data.items.length === 0 && !loading && <Empty>No strings match.</Empty>}
        {data.items.map((s, i) => (
          <div key={s.addr + s.enc + i} className="srow">
            <span className="mono dim">{s.enc === "stack" ? "stack" : hexRaw(s.addr)}</span>
            <Pill tone={s.enc === "stack" ? "rose" : s.enc === "utf16" ? "violet" : "neutral"}>{s.enc}</Pill>
            <code>{mark(s.text, q)}</code>
            <span className="users">{s.users.slice(0, 3).map((u) => (byName.current.has(u) ? <button key={u} className="link" onClick={() => openFn(parseInt(byName.current.get(u), 16))}>{u}</button> : <i key={u}>{u}</i>))}</span>
          </div>
        ))}
        {data.items.length < data.total && <button className="chip-btn more" onClick={() => load(data.items.length, true)}>{loading ? "loading…" : `show ${Math.min(200, data.total - data.items.length)} more`}</button>}
      </div>
    </Glass>
  );
}
