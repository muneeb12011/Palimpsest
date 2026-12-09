import { startTransition, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Glass, Icon, Logo, Meta, Pill } from "./ui.jsx";
import { api, kb } from "./util.js";
import Overview from "./Overview.jsx";
import Functions from "./Functions.jsx";
import Workspace from "./Workspace.jsx";
import Strings from "./Strings.jsx";
import Imports from "./Imports.jsx";
import Compare from "./Compare.jsx";

const NAV = [
  ["overview", "Overview", "overview"],
  ["functions", "Functions", "functions"],
  ["graph", "Workspace", "graph"],
  ["strings", "Strings", "strings"],
  ["imports", "Imports", "imports"],
  ["compare", "Compare", "compare"],
];

function useTheme() {
  const [theme, setTheme] = useState(() => {
    try { return localStorage.getItem("palimpsest-theme") || (matchMedia("(prefers-color-scheme: light)").matches ? "vellum" : "obsidian"); }
    catch { return "obsidian"; }
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("palimpsest-theme", theme); } catch { /* private mode */ }
  }, [theme]);
  return [theme, () => setTheme((t) => (t === "obsidian" ? "vellum" : "obsidian"))];
}

export default function App() {
  const [theme, toggleTheme] = useTheme();
  const [sessions, setSessions] = useState([]);
  const [active, setActive] = useState(null);
  const reports = useRef(new Map());
  const [report, setReport] = useState(null);
  const [view, setView] = useState("overview");
  const [fnAddr, setFnAddr] = useState(null);
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef(null);

  const refresh = useCallback(async (pick) => {
    const list = await api("/api/sessions");
    setSessions(list);
    if (pick) setActive(pick);
    else setActive((a) => (a && list.some((s) => s.id === a) ? a : list[0]?.id ?? null));
    return list;
  }, []);

  useEffect(() => { refresh().catch((e) => setError(e.message)); }, [refresh]);

  useEffect(() => {
    if (!active) { setReport(null); return; }
    const hit = reports.current.get(active);
    if (hit) { setReport(hit); return; }
    api(`/api/s/${active}/report`).then((r) => { reports.current.set(active, r); setReport(r); }).catch((e) => setError(e.message));
  }, [active]);

  useEffect(() => { setFnAddr(null); }, [active]);

  const upload = useCallback(async (files) => {
    let last = null;
    for (const f of files) {
      setBusy(`Analyzing ${f.name} (${kb(f.size)})…`);
      setError(null);
      try {
        const r = await api(`/api/upload?name=${encodeURIComponent(f.name)}`, { method: "POST", body: f });
        reports.current.set(r.id, r);
        last = r.id;
      } catch (e) { setError(`${f.name}: ${e.message}`); }
    }
    setBusy(null);
    if (last) { await refresh(last); setView("overview"); }
  }, [refresh]);

  useEffect(() => {
    let depth = 0;
    const has = (e) => [...(e.dataTransfer?.types || [])].includes("Files");
    const enter = (e) => { if (has(e)) { depth++; setDragging(true); e.preventDefault(); } };
    const over = (e) => { if (has(e)) e.preventDefault(); };
    const leave = () => { depth = Math.max(0, depth - 1); if (!depth) setDragging(false); };
    const drop = (e) => { if (!has(e)) return; e.preventDefault(); depth = 0; setDragging(false); upload([...e.dataTransfer.files]); };
    addEventListener("dragenter", enter); addEventListener("dragover", over); addEventListener("dragleave", leave); addEventListener("drop", drop);
    return () => { removeEventListener("dragenter", enter); removeEventListener("dragover", over); removeEventListener("dragleave", leave); removeEventListener("drop", drop); };
  }, [upload]);

  const openFn = useCallback((addr) => { startTransition(() => { setFnAddr(addr); setView("graph"); }); }, []);
  const goView = useCallback((id) => startTransition(() => setView(id)), []);

  const body = useMemo(() => {
    if (!report) return null;
    const common = { report, sid: active, openFn };
    switch (view) {
      case "functions": return <Functions {...common} />;
      case "graph": return <Workspace {...common} fnAddr={fnAddr} setFnAddr={setFnAddr} />;
      case "strings": return <Strings {...common} />;
      case "imports": return <Imports {...common} />;
      case "compare": return <Compare {...common} sessions={sessions} upload={upload} />;
      default: return <Overview {...common} go={goView} />;
    }
  }, [report, view, active, fnAddr, sessions, openFn, upload, goView]);

  return (
    <div className="app">
      <Backdrop />
      <nav className="rail glass" aria-label="Sections">
        <div className="brand"><Logo /><span>Palimpsest</span></div>
        <ul>
          {NAV.map(([id, label, icon]) => (
            <li key={id}>
              <button className={view === id ? "on" : ""} onClick={() => goView(id)} disabled={!report && id !== "overview"}>
                <Icon name={icon} /><span>{label}</span>
              </button>
            </li>
          ))}
        </ul>
        <div className="rail-foot">
          <button className="ghost" onClick={() => fileInput.current?.click()}><Icon name="upload" /><span>Open binary</span></button>
          <button className="ghost" onClick={toggleTheme} aria-label="Toggle theme"><Icon name={theme === "obsidian" ? "sun" : "moon"} /><span>{theme === "obsidian" ? "Vellum" : "Obsidian"}</span></button>
          <input ref={fileInput} type="file" multiple hidden onChange={(e) => { upload([...e.target.files]); e.target.value = ""; }} />
        </div>
      </nav>

      <main className="stage">
        <header className="topbar">
          <div className="tabs" role="tablist" aria-label="Loaded binaries">
            {sessions.map((s) => (
              <button key={s.id} role="tab" aria-selected={s.id === active} className={`tab ${s.id === active ? "on" : ""}`} onClick={() => setActive(s.id)}>
                <Pill tone={s.format === "PE" ? "violet" : "amber"}>{s.format}</Pill>{s.name}
              </button>
            ))}
          </div>
          {report && <Meta className="topmeta mono" items={[report.machine, `${report.bits}-bit`, kb(report.size)]} />}
        </header>
        {error && <div className="toast bad" role="alert">{error}<button onClick={() => setError(null)} aria-label="dismiss"><Icon name="close" size={14} /></button></div>}
        {report ? <div className="page" key={`${active}-${view}`}>{body}</div> : <Welcome onPick={() => fileInput.current?.click()} loading={sessions.length > 0 && !report} />}
      </main>

      {busy && <div className="busy glass"><span className="spinner" />{busy}</div>}
      {dragging && <div className="dropveil"><Glass className="dropcard"><Icon name="upload" size={42} /><h2>Release to analyze</h2><p>ELF or PE files are parsed and disassembled locally, never executed</p></Glass></div>}
    </div>
  );
}

function Backdrop() {
  return (
    <div className="backdrop" aria-hidden="true">
      <i className="blob b1" /><i className="blob b2" /><i className="blob b3" /><i className="blob b4" />
      <div className="ghost-text">{GHOST}</div>
      <div className="grain" />
    </div>
  );
}

// the "earlier writing" beneath the glass: a faded hex dump
const GHOST = Array.from({ length: 46 }, (_, r) =>
  `${(0x1000 + r * 16).toString(16).padStart(8, "0")}  ` +
  Array.from({ length: 16 }, (_, c) => ((r * 2654435761 + c * 40503 + (r ^ c) * 977) >>> 3 & 255).toString(16).padStart(2, "0")).join(" ")
).join("\n");

function Welcome({ onPick, loading }) {
  return (
    <div className="welcome">
      <Glass className="welcome-card">
        <Logo size={64} />
        <h1>Read what the binary says,<br /><em>and what it tries to hide.</em></h1>
        <p>{loading ? "Loading analysis…" : "Drop an ELF or PE executable anywhere on this page. Palimpsest parses it, disassembles it with its own x86-64 decoder, recovers functions and control flow, and lays the findings out here."}</p>
        <div className="welcome-actions">
          <button className="primary" onClick={onPick}><Icon name="upload" /> Choose a binary</button>
          <span className="hint mono">or: palimpsest serve ./a.out</span>
        </div>
      </Glass>
    </div>
  );
}