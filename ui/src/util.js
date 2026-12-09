export const hex = (n) => (n == null ? "" : "0x" + Number(n).toString(16));
export const hexRaw = (n) => Number(n).toString(16);
export const fromHex = (s) => parseInt(String(s).replace(/^0x/, ""), 16);
export const kb = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
export const clamp = (v, a, b) => Math.min(b, Math.max(a, v));

export async function api(path, opts) {
  const r = await fetch(path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || `${r.status}`);
  return body;
}

// entropy 0..8 -> hue from cool teal (structured) to hot rose (random/encrypted)
export function entropyColor(e) {
  const t = clamp(e / 8, 0, 1);
  const hue = 175 - t * 175 + (t > 0.85 ? 0 : 0); // 175 (teal) -> 0 (red)
  return `hsl(${hue} 78% ${58 - t * 6}%)`;
}

const MN_CLASS = [
  [/^(call)$/, "call"], [/^(ret|retn|iret.*)$/, "ret"], [/^(jmp|notrack jmp)$/, "jmp"], [/^j[a-z]+$/, "cjmp"],
  [/^(push|pop)$/, "stack"], [/^(cmp|test)$/, "cmp"], [/^(mov.*|lea|xchg|cmov.*)$/, "mov"],
  [/^(hlt|ud2|int3|syscall|sysenter|int)$/, "trap"], [/^(nop|endbr64|data16|xchg)$/, "nop"],
];
export function mnClass(mn) {
  for (const [re, c] of MN_CLASS) if (re.test(mn)) return c;
  if (/^v/.test(mn) || /^(p|add|sub|mul|div|xor|and|or|shl|shr|sar|neg|not|inc|dec|imul|idiv)/.test(mn)) return "alu";
  return "other";
}
