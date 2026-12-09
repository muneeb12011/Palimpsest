import { useEffect, useMemo, useRef, useState } from "react";
import { CopyButton, CountUp, Glass, Icon, Meta, Pill, PanelTitle, Ring } from "./ui.jsx";
import { api, entropyColor, kb } from "./util.js";

function posture(r) {
  const s = r.security;
  const yes = (v) => (v ? "ok" : "bad");
  if (r.format === "PE") {
    return [
      ["ASLR", yes(s.aslr), s.aslr ? "dynamic base" : "fixed image base"],
      ["High-entropy VA", s.high_entropy_va ? "ok" : "warn", "64-bit ASLR range"],
      ["DEP / NX", yes(s.dep), "non-executable data"],
      ["Control Flow Guard", s.cfg ? "ok" : "warn", s.cfg ? "indirect-call checks" : "not enabled"],
      ["Stack cookie (/GS)", s.gs_cookie ? "ok" : "warn", s.gs_cookie ? "security cookie present" : "no cookie in load config"],
      ["Structured EH", s.seh ? "ok" : "warn", s.seh ? "SEH allowed" : "no-SEH image"],
      ["Authenticode", s.signed ? "ok" : "info", s.signed ? "certificate table present" : "unsigned"],
      ["W+X sections", s.rwx_sections.length ? "bad" : "ok", s.rwx_sections.join(", ") || "none"],
    ];
  }
  const relro = s.relro;
  return [
    ["PIE / ASLR", yes(s.pie), s.pie ? "position independent" : "fixed load address"],
    ["NX stack", s.nx === null ? "warn" : yes(s.nx), s.nx === null ? "no GNU_STACK header" : s.nx ? "non-executable" : "executable stack"],
    ["RELRO", relro === "full" ? "ok" : relro === "partial" ? "warn" : "bad", relro],
    ["Stack canary", s.canary ? "ok" : "warn", s.canary ? "__stack_chk_fail referenced" : "none found"],
    ["FORTIFY_SOURCE", s.fortify.length ? "ok" : "info", s.fortify.length ? `${s.fortify.length} *_chk imports` : "no checked libc calls"],
    ["CET IBT", s.cet_ibt ? "ok" : "info", s.cet_ibt ? "endbr64 landing pads" : "not marked"],
    ["Symbols", "info", s.stripped ? "stripped" : "present"],
    ["W+X segments", s.rwx_segments.length ? "bad" : "ok", s.rwx_segments.join(", ") || "none"],
  ];
}

const TONE_ICON = { ok: "check", warn: "alert", bad: "alert", info: "dot" };

function verdict(items) {
  const bad = items.filter((i) => i[1] === "bad").length;
  const ok = items.filter((i) => i[1] === "ok").length;
  const ratio = ok / items.length;
  if (bad === 0 && ratio >= 0.75) return ["teal", "Well hardened", "Standard exploit mitigations are in place and nothing is writable and executable."];
  if (bad <= 1 && ratio >= 0.5) return ["amber", "Partly hardened", "Most mitigations are present, but a few are missing or only partial."];
  return ["rose", "Weakly hardened", "Several mitigations are missing, so memory-corruption bugs would be easier to exploit."];
}

const SEV_ORDER = { high: 0, medium: 1, low: 2 };
const sevTone = (s) => (s === "high" ? "bad" : s === "medium" ? "warn" : s === "low" ? "ok" : "info");

export default function Overview({ report: r, sid, go, openFn }) {
  const items = useMemo(() => posture(r), [r]);
  const score = items.filter((i) => i[1] === "ok").length;
  const [vTone, vTitle, vText] = useMemo(() => verdict(items), [items]);
  const [sec, setSec] = useState(null);
  const sections = useMemo(() => r.sections.filter((s) => s.size > 0), [r]);
  const biggest = useMemo(() => (sections.find((s) => s.name === ".text") || sections[0])?.name, [sections]);
  useEffect(() => { setSec(biggest); }, [biggest]);
  // keep the selected layer in view when the ribbon is wider than the panel
  const ribbon = useRef(null);
  useEffect(() => {
    const wrap = ribbon.current, on = wrap?.querySelector(".seg.on");
    if (wrap && on) wrap.scrollTo({ left: on.offsetLeft - (wrap.clientWidth - on.offsetWidth) / 2, behavior: "smooth" });
  }, [sec]);

  const facts = [
    ["Entry", r.entry], ["Type", r.type], ["Language", r.info.language], ["Compiler", Array.isArray(r.info.compiler) ? r.info.compiler[0] : r.info.compiler],
    ["Build ID", r.info.build_id], ["Interpreter", r.info.interpreter], ["Import hash", r.info.imphash], ["Subsystem", r.info.subsystem],
    ["PDB", r.info.pdb?.path], ["Linker", r.info.linker],
  ].filter(([, v]) => v);

  const crypto = useMemo(() => {
    const m = new Map();
    r.crypto.forEach((c) => { const e = m.get(c.algorithm) || { t: 0, i: 0 }; c.kind === "table" ? e.t++ : e.i++; m.set(c.algorithm, e); });
    return [...m.entries()];
  }, [r]);
  const caps = useMemo(() => [...r.capabilities].sort((a, b) => (SEV_ORDER[a.severity] ?? 3) - (SEV_ORDER[b.severity] ?? 3)), [r]);
  const highCaps = caps.filter((c) => c.severity === "high").length;
  const hotFns = useMemo(() => (r.functions ? [...r.functions].sort((a, b) => b.complexity - a.complexity).slice(0, 6) : []), [r]);
  const maxCC = Math.max(1, ...hotFns.map((f) => f.complexity));

  const kpis = r.stats
    ? [["Functions", r.stats.functions, "var(--amber)"], ["Basic blocks", r.stats.blocks, "var(--teal)"], ["Instructions", r.stats.instructions, "var(--violet)"], ["Jump tables", r.stats.jump_tables, "var(--blue)"], ["No-return", r.stats.noreturn, "var(--rose)"], ["Anomalies", r.stats.anomalies, r.stats.anomalies ? "var(--rose)" : "var(--teal)"]]
    : [];

  return (
    <div className="grid overview">
      <Glass className="hero span-12">
        <div className="hero-top">
          <div>
            <div className="hero-kind"><Pill tone={r.format === "PE" ? "violet" : "amber"}>{r.format}</Pill><Meta items={[r.type, r.machine, `${r.bits}-bit`]} /></div>
            <h1 className="hero-name">{r.name}</h1>
          </div>
          <div className="hash-box mono">
            <span className="dim">sha256</span>
            <code>{r.hashes.sha256.slice(0, 20)}…{r.hashes.sha256.slice(-8)}</code>
            <CopyButton text={r.hashes.sha256} />
          </div>
        </div>
        <div className="kpis" style={{ "--n": kpis.length ? kpis.length + 2 : 5 }}>
          {kpis.length > 0
            ? kpis.map(([k, v, c]) => <div className="kpi" key={k} style={{ "--k": c }}><b><CountUp value={v} /></b><span>{k}</span></div>)
            : <div className="kpi wide" style={{ "--k": "var(--amber)" }}><b>—</b><span>{r.warnings[r.warnings.length - 1]}</span></div>}
          <div className="kpi" style={{ "--k": "var(--blue)" }}><b><CountUp value={r.imports.length} /></b><span>Imports</span></div>
          <div className="kpi" style={{ "--k": "var(--lime)" }}><b>{kb(r.size)}</b><span>File size</span></div>
        </div>
        {r.warnings.length > 0 && r.stats && <ul className="warns">{r.warnings.map((w) => <li key={w}><Icon name="alert" size={14} />{w}</li>)}</ul>}
      </Glass>

      <Glass className="span-8">
        <PanelTitle aside={<span className="dim">{score} of {items.length} checks pass</span>} icon={<Icon name="shield" size={17} />}>Security posture</PanelTitle>
        <div className="score">
          <Ring value={score} max={items.length} tone={vTone} label="Hardening checks passed" caption="passed" />
          <div><h3>{vTitle}</h3><p>{vText}</p></div>
        </div>
        <div className="posture">
          {items.map(([label, tone, detail]) => (
            <div key={label} className={`ptile t-${tone}`}>
              <span className="ico"><Icon name={TONE_ICON[tone]} size={15} /></span>
              <div><b>{label}</b><span>{detail}</span></div>
            </div>
          ))}
        </div>
      </Glass>

      <Glass className="span-4">
        <PanelTitle icon={<Icon name="layers" size={17} />}>Identity</PanelTitle>
        <dl className="facts">
          {facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd className={k === "Build ID" || k === "Import hash" || k === "Entry" ? "mono" : ""}>{String(v)}</dd></div>)}
          {r.libraries.length > 0 && <div><dt>Libraries</dt><dd className="chips">{r.libraries.slice(0, 12).map((l) => <Pill key={l}>{l}</Pill>)}</dd></div>}
        </dl>
      </Glass>

      <Glass className="span-12">
        <PanelTitle aside={<span className="scale dim">Low<i style={{ background: `linear-gradient(90deg, ${entropyColor(0)}, ${entropyColor(4)}, ${entropyColor(8)})` }} />High entropy</span>}>Layers and entropy</PanelTitle>
        <div className="ribbon-wrap" ref={ribbon}>
          <div className="ribbon" role="list">
            {sections.map((s) => (
              <button key={s.name} role="listitem" className={`seg ${sec === s.name ? "on" : ""}`}
                style={{ "--g": Math.max(Math.sqrt(s.size), 12), background: `linear-gradient(180deg, ${entropyColor(s.entropy)}, color-mix(in oklab, ${entropyColor(s.entropy)} 55%, transparent))` }}
                onClick={() => setSec(s.name)} title={`${s.name}: ${kb(s.size)}, ${s.perms}, entropy ${s.entropy}`}>
                <span>{s.name}</span><em>{s.entropy.toFixed(2)}</em>
              </button>
            ))}
          </div>
        </div>
        <EntropyChart sid={sid} section={sec} meta={sections.find((s) => s.name === sec)} />
        <div className="packers">
          {r.packers.length === 0
            ? <Pill tone="ok">No packer or protector indicators</Pill>
            : r.packers.map((p, i) => <Pill key={i} tone={p.confidence === "high" ? "bad" : p.confidence === "medium" ? "warn" : "info"} title={p.evidence.join("; ")}>{p.packer} ({p.confidence})</Pill>)}
        </div>
      </Glass>

      <Glass className="span-7">
        <PanelTitle aside={<><span className="dim">inferred from imports</span>{highCaps > 0 && <Pill tone="bad">{highCaps} high</Pill>}</>} icon={<Icon name="bolt" size={17} />}>Capabilities</PanelTitle>
        {caps.length === 0 && <p className="dim">No capability rules matched the imported APIs.</p>}
        <ul className="caps">
          {caps.map((c) => (
            <li key={c.name}>
              <Pill tone={sevTone(c.severity)}>{c.severity}</Pill>
              <div><b>{c.name}</b><span className="d">{c.description}</span><div className="tags">{c.evidence.slice(0, 6).map((e) => <code key={e}>{e}</code>)}</div></div>
            </li>
          ))}
        </ul>
      </Glass>

      <Glass className="span-5">
        <PanelTitle aside={<span className="dim">{r.crypto.length} hits</span>} icon={<Icon name="key" size={17} />}>Crypto constants</PanelTitle>
        {crypto.length === 0 && <p className="dim">No known tables or constants.</p>}
        <ul className="cryptos">
          {crypto.map(([alg, e]) => (
            <li key={alg}><b>{alg}</b><span>{e.t > 0 && <Pill tone="violet">{e.t} table{e.t > 1 ? "s" : ""}</Pill>}{e.i > 0 && <Pill tone="amber">{e.i} constant{e.i > 1 ? "s" : ""} in code</Pill>}</span></li>
          ))}
        </ul>
      </Glass>

      {hotFns.length > 0 && (
        <Glass className="span-12">
          <PanelTitle aside={<button className="chip-btn" onClick={() => go("functions")}>All functions</button>}>Where the complexity lives</PanelTitle>
          <ol className="hotlist">
            {hotFns.map((f) => (
              <li key={f.addr}>
                <button onClick={() => openFn(parseInt(f.addr, 16))}>
                  <b>{f.name}</b><span className="mono dim">{f.addr}</span>
                  <i style={{ "--w": Math.max(4, (f.complexity / maxCC) * 100) + "%" }} /><em>complexity {f.complexity}, {f.blocks} blocks, {f.loops} loops</em>
                  <Icon name="chevron" size={15} />
                </button>
              </li>
            ))}
          </ol>
        </Glass>
      )}
    </div>
  );
}

function EntropyChart({ sid, section, meta }) {
  const [d, setD] = useState(null);
  useEffect(() => {
    if (!section) return;
    let live = true;
    setD(null);
    api(`/api/s/${sid}/entropy?section=${encodeURIComponent(section)}`).then((x) => live && setD(x)).catch(() => live && setD({ values: [] }));
    return () => { live = false; };
  }, [sid, section]);
  const W = 1000, H = 120;
  const v = d?.values || [];
  const { pts, line, peak, mean } = useMemo(() => {
    const pts = v.map((e, i) => [(i / Math.max(1, v.length - 1)) * W, H - (e / 8) * (H - 10) - 5]);
    const line = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join("");
    let peak = 0, sum = 0;
    for (const e of v) { if (e > peak) peak = e; sum += e; }
    return { pts, line, peak, mean: v.length ? sum / v.length : 0 };
  }, [v]);
  return (
    <div className="echart">
      <div className="echart-head mono">
        <Meta items={[section, meta && kb(meta.size), meta?.perms, d && v.length > 0 && `${d.window}-byte windows`]} />
        {v.length > 0 && <span className="echart-stats"><span>peak <b>{peak.toFixed(2)}</b></span><span>mean <b>{mean.toFixed(2)}</b></span></span>}
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={`Entropy profile of ${section}`}>
        <defs><linearGradient id="eg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="var(--amber)" stopOpacity=".55" /><stop offset="1" stopColor="var(--amber)" stopOpacity="0" /></linearGradient></defs>
        {[2, 4, 6, 7.2].map((t) => <line key={t} x1="0" x2={W} y1={H - (t / 8) * (H - 10) - 5} y2={H - (t / 8) * (H - 10) - 5} className={t > 7 ? "gl hot" : "gl"} />)}
        {pts.length > 1 && <><path d={`${line}L${W},${H}L0,${H}Z`} fill="url(#eg)" /><path d={line} fill="none" stroke="var(--amber)" strokeWidth="2" vectorEffect="non-scaling-stroke" /></>}
      </svg>
      {d && v.length === 0 && <div className="echart-empty">no file-backed bytes</div>}
    </div>
  );
}