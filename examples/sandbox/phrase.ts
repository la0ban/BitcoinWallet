/**
 * The offline recovery-phrase page.
 *
 * Takes a recovery phrase (and optional password), derives account-level public keys, saves them to a file and
 * forgets the phrase. It refuses to work when served from anywhere but this computer, and while the computer is
 * online. It has no code that talks to the network, and the page's Content-Security-Policy forbids it besides.
 */
import * as phrase from "./phraseKeys";

const byId = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

const words = byId<HTMLTextAreaElement>("words");
const password = byId<HTMLInputElement>("password");
const accounts = byId<HTMLInputElement>("accounts");
const override = byId<HTMLInputElement>("override");
const make = byId<HTMLButtonElement>("make");
const netStatus = byId<HTMLDivElement>("net-status");
const wordsStatus = byId<HTMLDivElement>("words-status");
const makeStatus = byId<HTMLDivElement>("make-status");

let working = false;
/** The last file made, kept so it can be saved again. It holds public keys only. */
let saved: { name: string; text: string } | undefined;

function setStatus(box: HTMLElement, kind: "ok" | "bad" | "", text: string): void {
  box.textContent = text;
  box.className = `status${kind ? ` ${kind}` : ""}`;
}

function isOffline(): boolean {
  return !navigator.onLine || override.checked;
}

function accountCount(): number | undefined {
  const n = Number(accounts.value);
  return Number.isInteger(n) && n >= 1 && n <= 1000 ? n : undefined;
}

function update(): void {
  const offline = isOffline();
  byId("override-row").hidden = !navigator.onLine;
  if (!navigator.onLine) {
    setStatus(netStatus, "ok", "This computer is offline. You can enter the phrase.");
  } else if (override.checked) {
    setStatus(netStatus, "ok", "Continuing on your word that this computer is offline.");
  } else {
    setStatus(netStatus, "bad", "This computer is connected to a network. Disconnect it before entering anything.");
  }
  words.disabled = !offline || working;
  password.disabled = !offline || working;

  const check = words.value.trim() ? phrase.checkPhrase(words.value) : undefined;
  if (!check) setStatus(wordsStatus, "", "");
  else if (check.ok) setStatus(wordsStatus, "ok", `${check.wordCount} words, and the phrase's built-in check passes.`);
  else setStatus(wordsStatus, "bad", check.problem || "");

  make.disabled = working || !offline || !check || !check.ok || accountCount() === undefined;
}

function save(file: { name: string; text: string }): void {
  const url = URL.createObjectURL(new Blob([file.text], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = file.name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

async function showPreview(file: phrase.PublicKeysFile): Promise<void> {
  const preview = byId("preview");
  preview.textContent = "";
  for (const wallet of file.wallets) {
    const heading = document.createElement("p");
    const strong = document.createElement("strong");
    strong.textContent = file.wallets.length > 1 ? `Wallet: ${wallet.label}` : "This wallet";
    heading.appendChild(strong);
    preview.appendChild(heading);
    const table = document.createElement("table");
    for (const row of await phrase.previewAddresses(wallet)) {
      const tr = document.createElement("tr");
      const what = document.createElement("td");
      what.textContent = row.what;
      const address = document.createElement("td");
      address.className = "mono";
      address.textContent = row.address;
      tr.append(what, address);
      table.appendChild(tr);
    }
    preview.appendChild(table);
  }
}

async function makeFile(): Promise<void> {
  const count = accountCount();
  if (working || !isOffline() || count === undefined) return;
  working = true;
  byId("result").hidden = true;
  update();
  setStatus(makeStatus, "", "Working. This takes a few seconds.");
  // Let the message appear before the computation starts.
  await new Promise((resolve) => setTimeout(resolve, 50));
  try {
    const file = phrase.buildPublicKeysFile(words.value, password.value, { accounts: count });
    // The secrets are no longer needed: drop them from the page straight away.
    words.value = "";
    password.value = "";
    const stamp = new Date().toISOString().slice(0, 16).replace(/[-:]/g, "").replace("T", "-");
    saved = { name: `public-keys-${stamp}.json`, text: JSON.stringify(file) };
    save(saved);
    await showPreview(file);
    setStatus(
      makeStatus,
      "ok",
      `Saved ${saved.name} to your downloads. It holds ${
        file.wallets.length > 1 ? `${file.wallets.length} wallets` : "one wallet"
      }, prepared for ${file.accounts} accounts.`
    );
    byId("result").hidden = false;
  } catch (e) {
    setStatus(makeStatus, "bad", e instanceof Error ? e.message : String(e));
  } finally {
    working = false;
    update();
  }
}

// A recovery phrase must never be typed into a page that comes from somewhere else.
const local = ["localhost", "127.0.0.1", "[::1]", ""].includes(location.hostname);
if (!local) {
  byId("blocked").hidden = false;
  byId("steps").hidden = true;
} else {
  window.addEventListener("online", update);
  window.addEventListener("offline", update);
  override.addEventListener("change", update);
  words.addEventListener("input", update);
  accounts.addEventListener("input", update);
  byId<HTMLInputElement>("show-password").addEventListener("change", (e) => {
    password.type = (e.target as HTMLInputElement).checked ? "text" : "password";
  });
  make.addEventListener("click", () => void makeFile());
  byId("save-again").addEventListener("click", () => {
    if (saved) save(saved);
  });
  update();
}
