#!/usr/bin/env node
/* eslint-disable @typescript-eslint/no-var-requires */
/**
 * Turns the built sandbox pages into single files that open with a double-click: no server and nothing to install.
 *
 *   standalone/1-recovery-phrase-OFFLINE.html   the offline recovery-phrase page
 *   standalone/2-address-finder.html            the sandbox, for scanning a public-keys file and looking up balances
 *
 * Run `yarn build` first; this only rewrites what the build put in public/. Scripts and images are inlined, and the
 * phrase page's Content-Security-Policy is tightened to allow exactly its own inlined scripts and no connections.
 */
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PUBLIC = path.join(__dirname, "public");
const OUT = path.join(__dirname, "standalone");

const SCRIPT_TAG = /<script\b[^>]*\bsrc=["']?\/?([^"'\s>]+\.js)["']?[^>]*>\s*<\/script>/g;
const IMAGE_SRC = /(<img\b[^>]*\bsrc=)["']?\/?([^"'\s>]+\.(svg|png))["']?/g;

/** Replaces every script tag that loads a built file with the file's contents. Returns the hashes for a CSP. */
function inlineScripts(html) {
  const names = Array.from(html.matchAll(SCRIPT_TAG), (m) => m[1]);
  const hashes = [];
  const out = html.replace(SCRIPT_TAG, (_, name) => {
    let code = fs.readFileSync(path.join(PUBLIC, name), "utf8");
    // The bundles pull each other in by file name; here they are all in the page already, in the same order.
    for (const other of names) code = code.split(`import"./${other}";`).join("");
    code = code.replace(/\/\/# sourceMappingURL=\S+\s*$/gm, "");
    // A literal closing tag inside the code would end the script element early, and an HTML comment opener changes
    // how the browser reads the rest of an inline script. The first is escaped; the second cannot be, safely.
    if (code.includes("<!--")) throw new Error(`${name} contains "<!--" and cannot be inlined safely.`);
    code = code.replace(/<\/script/gi, "<\\/script");
    hashes.push(`'sha256-${crypto.createHash("sha256").update(code, "utf8").digest("base64")}'`);
    return `<script type="module">${code}</script>`;
  });
  return { html: out, hashes, count: names.length };
}

function inlineImages(html) {
  return html.replace(IMAGE_SRC, (_, start, name, kind) => {
    const data = fs.readFileSync(path.join(PUBLIC, name)).toString("base64");
    return `${start}"data:image/${kind === "svg" ? "svg+xml" : kind};base64,${data}"`;
  });
}

function replaceOnce(html, pattern, replacement, what) {
  if (!pattern.test(html)) throw new Error(`Could not find ${what} in the built page; the page has changed.`);
  return html.replace(pattern, () => replacement);
}

function buildPhrasePage() {
  let { html, hashes, count } = inlineScripts(fs.readFileSync(path.join(PUBLIC, "phrase.html"), "utf8"));
  if (!count) throw new Error("The built phrase page has no scripts to inline.");
  // Only the inlined scripts may run, and the page may not connect to anything at all.
  html = replaceOnce(
    html,
    /content="default-src 'none';[^"]*"/,
    `content="default-src 'none'; script-src ${hashes.join(
      " "
    )}; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'"`,
    "the Content-Security-Policy"
  );
  html = replaceOnce(
    html,
    /<a\b[^>]*index\.html[^>]*>Address Finder<\/a>/,
    "Address Finder file (<strong>2-address-finder.html</strong>)",
    "the link to the finder"
  );
  if (/<script[^>]*\bsrc=/.test(html)) throw new Error("The phrase page still loads a script from elsewhere.");
  return html;
}

function buildFinderPage() {
  let { html, count } = inlineScripts(fs.readFileSync(path.join(PUBLIC, "index.html"), "utf8"));
  if (!count) throw new Error("The built sandbox page has no scripts to inline.");
  html = inlineImages(html);
  html = replaceOnce(
    html,
    /<a\b[^>]*phrase\.html[^>]*>offline recovery-phrase page<\/a>/,
    "offline recovery-phrase page (the file <strong>1-recovery-phrase-OFFLINE.html</strong>)",
    "the link to the phrase page"
  );
  return html;
}

fs.mkdirSync(OUT, { recursive: true });
const files = {
  "1-recovery-phrase-OFFLINE.html": buildPhrasePage(),
  "2-address-finder.html": buildFinderPage(),
};
for (const [name, html] of Object.entries(files)) {
  fs.writeFileSync(path.join(OUT, name), html);
  console.info(`${name}: ${(Buffer.byteLength(html) / 1024).toFixed(0)} KB`);
}
