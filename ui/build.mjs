// Bundles the React app into ../palimpsest/web (served by `palimpsest serve`). Usage: npm run build
import { build, context } from "esbuild";
import { copyFileSync, mkdirSync } from "node:fs";

const out = "../palimpsest/web";
mkdirSync(out, { recursive: true });
const opts = {
  entryPoints: { app: "src/main.jsx" },
  bundle: true,
  outdir: out,
  format: "iife",
  jsx: "automatic",
  loader: { ".jsx": "jsx", ".js": "jsx" },
  minify: !process.argv.includes("--watch"),
  sourcemap: process.argv.includes("--watch"),
  target: ["chrome110", "firefox110", "safari16"],
  define: { "process.env.NODE_ENV": '"production"' },
  logLevel: "info",
};
copyFileSync("public/index.html", `${out}/index.html`);
if (process.argv.includes("--watch")) {
  const ctx = await context(opts);
  await ctx.watch();
} else {
  await build(opts);
}
