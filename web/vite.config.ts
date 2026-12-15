import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { hostname } from "node:os";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL(".", import.meta.url));
// The API's port, and optionally this server's own, so a second copy (the mock, say) can run beside the first:
// KEELSON_PORT=4417 KEELSON_WEB_PORT=5273 npm run dev -- --mock
const apiPort = Number(process.env.KEELSON_PORT) || 4317;
const webPort = Number(process.env.KEELSON_WEB_PORT) || 5173;
// The address the API listens on, when it isn't this machine only (`npm run dev -- --host`): this server listens there too,
// so other machines on the network open the same page. Bound to every interface, the API is still asked on loopback.
const host = process.env.KEELSON_HOST || undefined;
const everywhere = host === "0.0.0.0" || host === "::";
const apiHost = !host || everywhere ? "127.0.0.1" : host.includes(":") ? `[${host}]` : host;

// Kumo's code highlighting loads Shiki's Oniguruma engine, Oniguruma's C library compiled to WebAssembly (622 KB,
// BSD-2-Clause), behind `engine === "wasm"`. Its import names a fixed file, so Rollup emits the chunk whether or not
// the branch runs. The SQL editor asks for the JavaScript engine (`<ShikiProvider engine="javascript">`), so the two
// chunks are replaced by a module that says so if anything ever asks for them, and the image carries none of
// Oniguruma's code (test/web-build.test.ts).
const KUMO_DIST = /[\\/]@cloudflare[\\/]kumo[\\/]dist[\\/]/;
const KUMO_CODE = /[\\/]@cloudflare[\\/]kumo[\\/]dist[\\/]code\.js$/;
const ONIGURUMA_CHUNK = /^\.\/chunks\/(?:engine-oniguruma|wasm)-[a-z0-9]+\.js$/;
const NO_ONIGURUMA = "\0keelson:no-oniguruma";
// Kumo also maps a lazy import of a TextMate grammar for each language it offers (BUNDLED_LANGS in its code.js), so
// Rollup emits every one of them, each from its own upstream project under its own license. Keelson highlights SQL
// only (LANGS in web/src/components/sql-editor.tsx), so every other language's import is replaced by one that fails
// with a message, and the image carries only Shiki's SQL grammar, the one THIRD_PARTY_NOTICES.md names. A language
// the app starts to highlight is added here, with its grammar's license in the notices.
const KEPT_LANGUAGES: readonly string[] = ["sql"];
const BUNDLED_LANGS = /const BUNDLED_LANGS = \{([^}]*)\};/;
const LANG_IMPORT = /^(\s*)([A-Za-z0-9_]+): \(\) => import\("\.\/chunks\/[^"]+"\)(,?)$/gm;

/** Kumo's code.js with an import only for the grammars Keelson highlights. */
function keepLanguages(code: string, kept: readonly string[] = KEPT_LANGUAGES): string {
  const map = BUNDLED_LANGS.exec(code);
  // A Kumo that names its grammars another way would bring every one back unseen, so the build stops instead.
  if (!map) throw new Error("Kumo's code.js no longer has BUNDLED_LANGS: change keepLanguages in web/vite.config.ts to match it.");
  const body = map[1].replace(LANG_IMPORT, (line, indent: string, lang: string, comma: string) =>
    kept.includes(lang)
      ? line
      : `${indent}${lang}: () => Promise.reject(new Error(${JSON.stringify(`Keelson's build leaves out Shiki's ${lang} grammar: add it to KEPT_LANGUAGES in web/vite.config.ts.`)}))${comma}`,
  );
  return code.replace(map[0], `const BUNDLED_LANGS = {${body}};`);
}

function kumoWhatRuns(): Plugin {
  return {
    name: "keelson:kumo-what-runs",
    enforce: "pre",
    resolveId(source, importer) {
      return importer && KUMO_DIST.test(importer) && ONIGURUMA_CHUNK.test(source) ? NO_ONIGURUMA : null;
    },
    load(id) {
      if (id !== NO_ONIGURUMA) return null;
      return [
        'const message = "Keelson\'s build leaves out Shiki\'s Oniguruma engine. Give ShikiProvider engine=\\"javascript\\".";',
        "export function createOnigurumaEngine() { throw new Error(message); }",
        "export default function () { throw new Error(message); }",
      ].join("\n");
    },
    transform(code, id) {
      return KUMO_CODE.test(id) ? { code: keepLanguages(code), map: null } : null;
    },
  };
}

export default defineConfig({
  root,
  base: "/",
  plugins: [kumoWhatRuns(), react(), tailwindcss()],
  build: {
    outDir: fileURLToPath(new URL("../dist/web", import.meta.url)),
    emptyOutDir: true,
    sourcemap: false,
    chunkSizeWarningLimit: 1500,
  },
  server: {
    port: webPort,
    host,
    // Vite answers to addresses and localhost; this adds the machine's own name (my-laptop.local) for people who type that.
    allowedHosts: host ? [hostname().toLowerCase()] : undefined,
    // A port chosen on purpose must be the one used: drifting to the next free one could pair this page with another copy's API.
    strictPort: !!process.env.KEELSON_WEB_PORT,
    // Keep the browser's Host header (Vite's string shorthand rewrites it to the target). The API's CSRF check
    // compares Origin with Host, so a rewritten Host blocks every POST in development.
    proxy: { "/api": { target: `http://${apiHost}:${apiPort}`, changeOrigin: false } },
  },
});
