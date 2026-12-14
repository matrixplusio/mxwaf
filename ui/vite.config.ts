import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { resolve } from "node:path";

// Build only: the dev server injects inline scripts for hot reload, which this
// policy would refuse. frame-ancestors cannot be set from a meta tag, so the
// server sends it as a header; this tag is the second layer, not the only one.
const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "manifest-src 'self'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

function cspMeta(): Plugin {
  return {
    name: "mxwaf-csp-meta",
    apply: "build",
    transformIndexHtml: () => [
      {
        tag: "meta",
        attrs: { "http-equiv": "Content-Security-Policy", content: CSP },
        injectTo: "head-prepend",
      },
    ],
  };
}

// Two pages: login.html is all that is served without a session, with the files it names; the
// server reads those names from it. index.html is the UI.
export default defineConfig({
  plugins: [react(), cspMeta()],
  build: {
    assetsInlineLimit: 0,
    sourcemap: false,
    rollupOptions: { input: { index: resolve(import.meta.dirname, "index.html"), login: resolve(import.meta.dirname, "login.html") } },
  },
});
