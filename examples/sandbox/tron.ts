/**
 * Tron USDT recovery page.
 *
 * Deliberately separate from the main sandbox: it only reads addresses from the
 * device and signs one USDT transfer at a time. It never wipes, loads or resets
 * the device and never handles a recovery phrase.
 */
import "regenerator-runtime/runtime";

import * as core from "@keepkey/hdwallet-core";
import * as keepkeyTcp from "@keepkey/hdwallet-keepkey-tcp";
import * as keepkeyWebUSB from "@keepkey/hdwallet-keepkey-webusb";

import * as tron from "./tronLib";

const BRIDGE_URL = "http://localhost:1646";

const keyring = new core.Keyring();
const usbAdapter = keepkeyWebUSB.WebUSBKeepKeyAdapter.useKeyring(keyring);
const bridgeAdapter = keepkeyTcp.TCPKeepKeyAdapter.useKeyring(keyring);

let wallet: any;
let scanning = false;
let stopRequested = false;
let sender: { address: string; path: tron.TronPath; balances: tron.Balances } | undefined;
let reviewed: { from: string; to: string; amount: bigint; fee: tron.FeeEstimate } | undefined;
const expectedAddresses = new Set<string>();

// ── small DOM helpers ────────────────────────────────────────────────

function el<T extends HTMLElement = HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing element #${id}`);
  return node as T;
}

function setStatus(id: string, text: string, kind: "" | "good" | "bad" | "muted" = "") {
  const node = el(id);
  node.textContent = text;
  node.className = "status" + (kind ? " " + kind : "");
}

function errorText(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (core.isIndexable(err)) {
    const msg = (err as any).message;
    if (typeof msg === "string") return msg;
    if (msg && typeof msg.message === "string") return msg.message;
  }
  try {
    return JSON.stringify(err);
  } catch {
    return String(err);
  }
}

function cell(row: HTMLTableRowElement, text: string, mono = false): HTMLTableCellElement {
  const td = row.insertCell();
  td.textContent = text;
  if (mono) td.className = "mono";
  return td;
}

const fmtUsdt = (v: bigint) => tron.formatUnits(v, tron.USDT_DECIMALS);
const fmtTrx = (v: bigint) => tron.formatUnits(v, 6);

function updateButtons() {
  const ready = !!wallet && !scanning;
  el<HTMLButtonElement>("scan").disabled = !ready;
  el<HTMLButtonElement>("scanCustom").disabled = !ready;
  el<HTMLButtonElement>("review").disabled = !wallet || !sender || scanning;
  el<HTMLButtonElement>("sendMax").disabled = !sender;
  el("stopScan").hidden = !scanning;
}

// ── step 1: expected addresses ───────────────────────────────────────

async function readExpected(): Promise<string[]> {
  const lines = el<HTMLTextAreaElement>("expected")
    .value.split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const unique = Array.from(new Set(lines));
  for (const addr of unique) await tron.addressToHex(addr); // throws with a readable message on a typo
  expectedAddresses.clear();
  unique.forEach((a) => expectedAddresses.add(a));
  return unique;
}

el("checkExpected").addEventListener("click", async () => {
  const table = el<HTMLTableElement>("expectedTable");
  const body = table.tBodies[0];
  body.replaceChildren();
  try {
    const addrs = await readExpected();
    if (!addrs.length) return setStatus("expectedStatus", "Enter at least one address.", "bad");
    table.hidden = false;
    setStatus("expectedStatus", "Reading balances…", "muted");
    for (const addr of addrs) {
      const row = body.insertRow();
      cell(row, addr, true);
      try {
        const b = await tron.getBalances(addr);
        cell(row, fmtUsdt(b.usdt));
        cell(row, fmtTrx(b.trxSun));
        cell(row, b.activated ? "" : "Never used on chain");
      } catch (err) {
        cell(row, "—");
        cell(row, "—");
        cell(row, errorText(err));
      }
    }
    setStatus("expectedStatus", "Done. These are the live on-chain balances.", "good");
  } catch (err) {
    setStatus("expectedStatus", errorText(err), "bad");
  }
});

// ── step 2: device ───────────────────────────────────────────────────

async function afterPair() {
  const features = await wallet.getFeatures();
  const label = features?.label || "KeepKey";
  const version = await wallet.getFirmwareVersion();
  if (!features?.initialized) {
    wallet = undefined;
    updateButtons();
    return setStatus("deviceStatus", "This KeepKey has no wallet on it (not set up), so it holds no addresses.", "bad");
  }
  const passphrase = features?.passphraseProtection ? " Passphrase protection is ON." : "";
  setStatus("deviceStatus", `Connected: ${label}, firmware ${version}.${passphrase}`, "good");
  updateButtons();
}

el("pairUsb").addEventListener("click", async () => {
  try {
    setStatus("deviceStatus", "Choose the KeepKey in the browser prompt…", "muted");
    wallet = await usbAdapter.pairDevice();
    await afterPair();
  } catch (err) {
    setStatus(
      "deviceStatus",
      `Could not connect over USB: ${errorText(
        err
      )}\nUse Chrome or Edge, and close KeepKey Desktop or any other app using the device.`,
      "bad"
    );
  }
});

el("pairBridge").addEventListener("click", async () => {
  try {
    setStatus("deviceStatus", "Connecting to KeepKey Desktop…", "muted");
    wallet = await bridgeAdapter.pairDevice(BRIDGE_URL);
    await afterPair();
  } catch (err) {
    setStatus("deviceStatus", `Could not reach KeepKey Desktop at ${BRIDGE_URL}. Make sure it is running.`, "bad");
  }
});

keyring.on(["*", "*", core.Events.DISCONNECT], () => {
  wallet = undefined;
  setStatus("deviceStatus", "Device disconnected.", "bad");
  updateButtons();
});

// PIN: the device shows a scrambled 3x3 grid; the user clicks positions here.
let pin = "";
const pinDialog = el<HTMLDialogElement>("pinDialog");
const renderPin = () => (el("pinDots").textContent = "•".repeat(pin.length));
for (const position of [7, 8, 9, 4, 5, 6, 1, 2, 3]) {
  const btn = document.createElement("button");
  btn.textContent = "•";
  btn.addEventListener("click", () => {
    if (pin.length < 9) pin += String(position);
    renderPin();
  });
  el("pinPad").appendChild(btn);
}
el("pinBack").addEventListener("click", () => {
  pin = pin.slice(0, -1);
  renderPin();
});
el("pinOk").addEventListener("click", () => {
  if (!pin || !wallet) return;
  const entered = pin;
  pin = "";
  pinDialog.close();
  wallet.sendPin(entered).catch((err: unknown) => console.error("sendPin failed", err));
});
keyring.on(["*", "*", core.Events.PIN_REQUEST], () => {
  pin = "";
  renderPin();
  if (!pinDialog.open) pinDialog.showModal();
});

const passDialog = el<HTMLDialogElement>("passDialog");
el("passOk").addEventListener("click", () => {
  const input = el<HTMLInputElement>("passInput");
  const value = input.value;
  input.value = "";
  passDialog.close();
  if (wallet) wallet.sendPassphrase(value).catch((err: unknown) => console.error("sendPassphrase failed", err));
});
keyring.on(["*", "*", core.Events.PASSPHRASE_REQUEST], () => {
  if (!passDialog.open) passDialog.showModal();
});

// ── step 3: scan ─────────────────────────────────────────────────────

function selectSender(address: string, path: tron.TronPath, balances: tron.Balances) {
  sender = { address, path, balances };
  reviewed = undefined;
  el<HTMLInputElement>("sendFrom").value = `${address}   (${path.path})`;
  el("confirmRow").hidden = true;
  setStatus("reviewBox", "");
  setStatus("sendStatus", "");
  updateButtons();
  el("sendTo").focus();
}

async function scan(paths: tron.TronPath[]) {
  if (!wallet || scanning) return;
  try {
    await readExpected();
  } catch (err) {
    return setStatus("scanStatus", `Step 1: ${errorText(err)}`, "bad");
  }
  scanning = true;
  stopRequested = false;
  updateButtons();
  const table = el<HTMLTableElement>("scanTable");
  const body = table.tBodies[0];
  body.replaceChildren();
  table.hidden = false;

  const found = new Set<string>();
  let funded = 0;
  let deviceErrors = 0;
  for (let i = 0; i < paths.length && !stopRequested; i++) {
    const path = paths[i];
    setStatus("scanStatus", `Checking ${i + 1} of ${paths.length}: ${path.path}`, "muted");
    const row = body.insertRow();
    cell(row, path.path, true).title = path.label;
    let address: string;
    try {
      address = await wallet.tronGetAddress({ addressNList: path.addressNList, showDisplay: false });
    } catch (err) {
      deviceErrors++;
      cell(row, `Device refused this path: ${errorText(err)}`).colSpan = 4;
      continue;
    }
    cell(row, address, true);
    try {
      const balances = await tron.getBalances(address);
      cell(row, fmtUsdt(balances.usdt));
      cell(row, fmtTrx(balances.trxSun));
      const use = document.createElement("button");
      use.textContent = "Use";
      use.className = "secondary";
      use.addEventListener("click", () => selectSender(address, path, balances));
      row.insertCell().appendChild(use);
      if (balances.usdt > BigInt(0) || balances.trxSun > BigInt(0)) {
        funded++;
        row.className = "funded";
      }
    } catch (err) {
      cell(row, `Balance lookup failed: ${errorText(err)}`).colSpan = 3;
    }
    if (expectedAddresses.has(address)) {
      found.add(address);
      row.className = "match";
    }
  }
  scanning = false;
  updateButtons();

  const missing = Array.from(expectedAddresses).filter((a) => !found.has(a));
  const lines: string[] = [];
  if (stopRequested) lines.push("Scan stopped.");
  if (found.size) lines.push(`Matched ${found.size} of your addresses (green). Press “Use” on one to send from it.`);
  if (expectedAddresses.size && missing.length) {
    lines.push(
      `Not found on this device: ${missing.join(", ")}.`,
      "Try a larger number above. If it still does not appear, the address was probably not created from this device's recovery phrase " +
        "(for example it was imported into another app by private key, or the wallet uses a different passphrase)."
    );
  }
  if (!expectedAddresses.size) lines.push(`${funded} address(es) with a balance (highlighted).`);
  if (deviceErrors) lines.push(`${deviceErrors} path(s) were refused by the device firmware.`);
  setStatus("scanStatus", lines.join("\n"), found.size && !missing.length ? "good" : "");
}

el("scan").addEventListener("click", () => {
  const count = Math.max(1, Math.min(100, Number(el<HTMLInputElement>("scanCount").value) || 10));
  scan(tron.scanPaths(count)).catch((err) => {
    scanning = false;
    updateButtons();
    setStatus("scanStatus", errorText(err), "bad");
  });
});

el("scanCustom").addEventListener("click", () => {
  try {
    const path = tron.parsePath(el<HTMLInputElement>("customPath").value);
    scan([path]).catch((err) => {
      scanning = false;
      updateButtons();
      setStatus("scanStatus", errorText(err), "bad");
    });
  } catch (err) {
    setStatus("scanStatus", errorText(err), "bad");
  }
});

el("stopScan").addEventListener("click", () => {
  stopRequested = true;
});

// ── step 4: send ─────────────────────────────────────────────────────

el("sendMax").addEventListener("click", () => {
  if (sender) el<HTMLInputElement>("sendAmount").value = fmtUsdt(sender.balances.usdt);
});

function invalidateReview() {
  reviewed = undefined;
  el("confirmRow").hidden = true;
  el<HTMLInputElement>("confirmCheck").checked = false;
  el<HTMLButtonElement>("send").disabled = true;
}
el("sendTo").addEventListener("input", invalidateReview);
el("sendAmount").addEventListener("input", invalidateReview);
el("confirmCheck").addEventListener("change", () => {
  el<HTMLButtonElement>("send").disabled = !el<HTMLInputElement>("confirmCheck").checked || !reviewed;
});

el("review").addEventListener("click", async () => {
  invalidateReview();
  setStatus("sendStatus", "");
  if (!sender) return;
  try {
    const from = sender.address;
    const to = el<HTMLInputElement>("sendTo").value.trim();
    await tron.addressToHex(to);
    if (to === from) throw new Error("Recipient is the same as the sending address");
    const amount = tron.parseUnits(el<HTMLInputElement>("sendAmount").value, tron.USDT_DECIMALS);
    if (amount <= BigInt(0)) throw new Error("Amount must be greater than zero");

    setStatus("reviewBox", "Checking balances and network fee…", "muted");
    const balances = await tron.getBalances(from);
    sender.balances = balances;
    if (amount > balances.usdt) throw new Error(`This address only holds ${fmtUsdt(balances.usdt)} USDT`);
    const fee = await tron.estimateTransferFee(from, to, amount);

    const lines = [
      `Send ${fmtUsdt(amount)} USDT`,
      `from ${from}`,
      `to   ${to}`,
      `Network fee: about ${fmtTrx(fee.burnSun)} TRX (never more than ${
        fee.feeLimitSun / tron.SUN_PER_TRX
      } TRX for energy).`,
      `TRX on the sending address: ${fmtTrx(balances.trxSun)}`,
    ];
    if (balances.trxSun < fee.burnSun) {
      const short = fmtTrx(fee.burnSun - balances.trxSun);
      lines.push(
        "",
        `Not enough TRX to pay the fee. Send at least ${short} more TRX (plus a little spare) to ${from} first, then review again.`,
        "Sending without enough TRX would fail and still burn the TRX that is there."
      );
      return setStatus("reviewBox", lines.join("\n"), "bad");
    }
    reviewed = { from, to, amount, fee };
    el("confirmRow").hidden = false;
    setStatus("reviewBox", lines.join("\n"));
  } catch (err) {
    setStatus("reviewBox", errorText(err), "bad");
  }
});

el("send").addEventListener("click", async () => {
  if (!reviewed || !sender || !wallet || sender.address !== reviewed.from) return;
  const { from, to, amount, fee } = reviewed;
  const path = sender.path;
  const sendBtn = el<HTMLButtonElement>("send");
  sendBtn.disabled = true;
  try {
    // Make sure the device still derives the sending address at this path.
    const onDevice = await wallet.tronGetAddress({ addressNList: path.addressNList, showDisplay: false });
    if (onDevice !== from) throw new Error("The connected device no longer matches the sending address");

    setStatus("sendStatus", "Building transaction…", "muted");
    const tx = await tron.buildUsdtTransfer(from, to, amount, fee.feeLimitSun);

    setStatus("sendStatus", "Confirm on the KeepKey screen…", "muted");
    const signed = await wallet.tronSignTx({ addressNList: path.addressNList, rawTx: tx.raw_data_hex });
    const signature =
      typeof signed.signature === "string" ? tron.fromHex(signed.signature) : new Uint8Array(signed.signature);

    setStatus("sendStatus", "Broadcasting…", "muted");
    const txid = await tron.broadcast(tx, signature);
    invalidateReview();
    setStatus(
      "sendStatus",
      `Sent. Transaction id: ${txid}\nTrack it at https://tronscan.org/#/transaction/${txid}\n` +
        "It is final once Tronscan shows it as confirmed with result SUCCESS.",
      "good"
    );
  } catch (err) {
    setStatus("sendStatus", `Not sent: ${errorText(err)}`, "bad");
    sendBtn.disabled = !el<HTMLInputElement>("confirmCheck").checked || !reviewed;
  }
});

updateButtons();
