/**
 * Tron helpers for the recovery page: address encoding, TRC-20 call data,
 * TronGrid requests, and a local check of the transaction TronGrid hands back
 * before it is sent to the device for signing.
 *
 * No device or DOM code lives here, so it can be exercised from Node.
 */

export const TRONGRID = "https://api.trongrid.io";
/** Tether USD (USDT) TRC-20 contract on Tron mainnet. */
export const USDT_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
export const USDT_DECIMALS = 6;
export const SUN_PER_TRX = 1_000_000;

const HARDENED = 0x80000000;
const TRANSFER_SELECTOR = "a9059cbb"; // transfer(address,uint256)
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// ── hex / hashing ────────────────────────────────────────────────────

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) throw new Error("Invalid hex string");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
}

// ── base58check addresses ────────────────────────────────────────────

function base58Decode(str: string): Uint8Array {
  let num = BigInt(0);
  for (const ch of str) {
    const idx = B58.indexOf(ch);
    if (idx < 0) throw new Error(`Invalid base58 character "${ch}"`);
    num = num * BigInt(58) + BigInt(idx);
  }
  let hex = num.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const body = num === BigInt(0) ? new Uint8Array(0) : fromHex(hex);
  let leading = 0;
  while (leading < str.length && str[leading] === "1") leading++;
  const out = new Uint8Array(leading + body.length);
  out.set(body, leading);
  return out;
}

function base58Encode(bytes: Uint8Array): string {
  let num = bytes.length ? BigInt("0x" + toHex(bytes)) : BigInt(0);
  let out = "";
  while (num > BigInt(0)) {
    out = B58[Number(num % BigInt(58))] + out;
    num = num / BigInt(58);
  }
  for (let i = 0; i < bytes.length && bytes[i] === 0; i++) out = "1" + out;
  return out;
}

/** Tron base58 address (T...) -> 21-byte hex starting with 41. Throws if the checksum is wrong. */
export async function addressToHex(address: string): Promise<string> {
  const raw = base58Decode(address.trim());
  if (raw.length !== 25) throw new Error(`"${address}" is not a Tron address (wrong length)`);
  const payload = raw.slice(0, 21);
  const checksum = raw.slice(21);
  const expected = (await sha256(await sha256(payload))).slice(0, 4);
  if (toHex(checksum) !== toHex(expected)) throw new Error(`"${address}" has a bad checksum (typo?)`);
  if (payload[0] !== 0x41) throw new Error(`"${address}" is not a Tron mainnet address`);
  return toHex(payload);
}

export async function hexToAddress(hex: string): Promise<string> {
  const payload = fromHex(hex);
  if (payload.length !== 21 || payload[0] !== 0x41) throw new Error("Not a Tron address hex");
  const checksum = (await sha256(await sha256(payload))).slice(0, 4);
  const full = new Uint8Array(25);
  full.set(payload, 0);
  full.set(checksum, 21);
  return base58Encode(full);
}

export async function isValidAddress(address: string): Promise<boolean> {
  try {
    await addressToHex(address);
    return true;
  } catch {
    return false;
  }
}

// ── amounts ──────────────────────────────────────────────────────────

/** "12.5" with 6 decimals -> 12500000n. Rejects anything that is not a plain positive decimal. */
export function parseUnits(value: string, decimals: number): bigint {
  const v = value.trim();
  if (!/^\d+(\.\d+)?$/.test(v)) throw new Error(`"${value}" is not a valid amount`);
  const [whole, frac = ""] = v.split(".");
  if (frac.length > decimals) throw new Error(`Amount has more than ${decimals} decimal places`);
  return BigInt(whole + frac.padEnd(decimals, "0"));
}

export function formatUnits(value: bigint, decimals: number): string {
  const s = value.toString().padStart(decimals + 1, "0");
  const whole = s.slice(0, s.length - decimals);
  const frac = s.slice(s.length - decimals).replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole;
}

// ── derivation paths ─────────────────────────────────────────────────

export interface TronPath {
  label: string;
  path: string;
  addressNList: number[];
}

/** m/44'/195'/N'/0/0 — one address per account. What KeepKey and Ledger use. */
export function accountStylePath(n: number): TronPath {
  return {
    label: `Account ${n}`,
    path: `m/44'/195'/${n}'/0/0`,
    addressNList: [HARDENED + 44, HARDENED + 195, HARDENED + n, 0, 0],
  };
}

/** m/44'/195'/0'/0/N — many addresses under account 0. What TronLink and some other wallets use. */
export function indexStylePath(n: number): TronPath {
  return {
    label: `Account 0, address ${n}`,
    path: `m/44'/195'/0'/0/${n}`,
    addressNList: [HARDENED + 44, HARDENED + 195, HARDENED + 0, 0, n],
  };
}

/** Every path to try for the first `count` accounts/indexes (the shared m/44'/195'/0'/0/0 appears once). */
export function scanPaths(count: number): TronPath[] {
  const out: TronPath[] = [];
  for (let n = 0; n < count; n++) out.push(accountStylePath(n));
  for (let n = 1; n < count; n++) out.push(indexStylePath(n));
  return out;
}

/** Parse "m/44'/195'/0'/0/3" into a path. Only Tron (coin type 195) paths are accepted. */
export function parsePath(path: string): TronPath {
  const parts = path.trim().replace(/^m\//i, "").split("/");
  if (parts.length < 3 || parts.length > 6) throw new Error("Path should look like m/44'/195'/0'/0/0");
  const addressNList = parts.map((p) => {
    const m = /^(\d+)(['hH]?)$/.exec(p);
    if (!m) throw new Error(`Bad path segment "${p}"`);
    const n = Number(m[1]);
    if (n >= HARDENED) throw new Error(`Path segment "${p}" is too large`);
    return m[2] ? HARDENED + n : n;
  });
  if (addressNList[0] !== HARDENED + 44 || addressNList[1] !== HARDENED + 195) {
    throw new Error("Tron paths must start with m/44'/195'");
  }
  return { label: "Custom path", path: "m/" + parts.join("/"), addressNList };
}

// ── TronGrid ─────────────────────────────────────────────────────────

// TronGrid allows only a few requests per second without an API key, so every
// request goes through one queue with a pause between calls and a retry on 429.
const REQUEST_SPACING_MS = 350;
let queue: Promise<unknown> = Promise.resolve();

function request(path: string, init?: RequestInit): Promise<any> {
  const run = async () => {
    for (let attempt = 0; ; attempt++) {
      const res = await fetch(TRONGRID + path, init);
      if (res.status === 429 && attempt < 5) {
        await new Promise((r) => setTimeout(r, 1500 * (attempt + 1)));
        continue;
      }
      await new Promise((r) => setTimeout(r, REQUEST_SPACING_MS));
      if (!res.ok) throw new Error(`TronGrid ${path} returned HTTP ${res.status}`);
      return res.json();
    }
  };
  const result = queue.then(run, run);
  queue = result.catch(() => undefined);
  return result;
}

function post(path: string, body: unknown): Promise<any> {
  return request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

function decodeMessage(msg: unknown): string {
  if (typeof msg !== "string") return "";
  try {
    return new TextDecoder().decode(fromHex(msg));
  } catch {
    return msg;
  }
}

function pad32(hex: string): string {
  return hex.padStart(64, "0");
}

export interface Balances {
  /** TRX balance in SUN (1 TRX = 1,000,000 SUN). */
  trxSun: bigint;
  /** USDT balance in base units (6 decimals). */
  usdt: bigint;
  /** False when the address has never been used on chain. */
  activated: boolean;
}

export async function getBalances(address: string): Promise<Balances> {
  const ownerHex = await addressToHex(address);
  const account = await post("/wallet/getaccount", { address, visible: true });
  const call = await post("/wallet/triggerconstantcontract", {
    owner_address: address,
    contract_address: USDT_CONTRACT,
    function_selector: "balanceOf(address)",
    parameter: pad32(ownerHex.slice(2)),
    visible: true,
  });
  const result = call?.constant_result?.[0];
  if (typeof result !== "string") {
    throw new Error(`Could not read USDT balance: ${decodeMessage(call?.result?.message) || "no result"}`);
  }
  return {
    trxSun: BigInt(account?.balance ?? 0),
    usdt: result ? BigInt("0x" + result) : BigInt(0),
    activated: !!account && Object.keys(account).length > 0,
  };
}

/** ABI-encoded arguments for transfer(address,uint256). */
export async function encodeTransferParams(to: string, amount: bigint): Promise<string> {
  if (amount <= BigInt(0)) throw new Error("Amount must be greater than zero");
  const toHexAddr = await addressToHex(to);
  return pad32(toHexAddr.slice(2)) + pad32(amount.toString(16));
}

export interface FeeEstimate {
  /** Energy the transfer is expected to use. */
  energyNeeded: number;
  /** Staked energy the sender already has available. */
  energyAvailable: number;
  /** Bandwidth (free + staked) the sender has available. */
  bandwidthAvailable: number;
  /** TRX expected to be burned, in SUN. */
  burnSun: bigint;
  /** fee_limit to put on the transaction, in SUN. The network never charges more than this. */
  feeLimitSun: number;
}

/** Rough bandwidth cost of a signed TRC-20 transfer, in bytes. */
const TRANSFER_BANDWIDTH = 350;
const MAX_FEE_LIMIT_SUN = 100 * SUN_PER_TRX;

export async function estimateTransferFee(from: string, to: string, amount: bigint): Promise<FeeEstimate> {
  const parameter = await encodeTransferParams(to, amount);
  const sim = await post("/wallet/triggerconstantcontract", {
    owner_address: from,
    contract_address: USDT_CONTRACT,
    function_selector: "transfer(address,uint256)",
    parameter,
    visible: true,
  });
  if (!sim?.result?.result || sim?.transaction?.ret?.[0]?.ret === "FAILED") {
    const why = decodeMessage(sim?.result?.message) || "the contract rejected the transfer";
    throw new Error(`Transfer would fail: ${why}`);
  }
  const energyNeeded = Number(sim.energy_used ?? 0);
  if (!energyNeeded) throw new Error("TronGrid did not return an energy estimate");

  const resources = await post("/wallet/getaccountresource", { address: from, visible: true });
  const energyAvailable = Math.max(0, Number(resources.EnergyLimit ?? 0) - Number(resources.EnergyUsed ?? 0));
  const bandwidthAvailable = Math.max(
    Math.max(0, Number(resources.freeNetLimit ?? 0) - Number(resources.freeNetUsed ?? 0)),
    Math.max(0, Number(resources.NetLimit ?? 0) - Number(resources.NetUsed ?? 0))
  );

  const params: Array<{ key: string; value?: number }> =
    (await request("/wallet/getchainparameters")).chainParameter ?? [];
  const energyFee = params.find((p) => p.key === "getEnergyFee")?.value;
  const bandwidthFee = params.find((p) => p.key === "getTransactionFee")?.value;
  if (!energyFee || !bandwidthFee) throw new Error("TronGrid did not return the current fee rates");

  const energyBurn = Math.max(0, energyNeeded - energyAvailable) * energyFee;
  const bandwidthBurn = bandwidthAvailable >= TRANSFER_BANDWIDTH ? 0 : TRANSFER_BANDWIDTH * bandwidthFee;
  // fee_limit only caps the energy cost. Allow 25% headroom over the estimate.
  const feeLimitSun = Math.min(MAX_FEE_LIMIT_SUN, Math.ceil(energyNeeded * energyFee * 1.25));

  return {
    energyNeeded,
    energyAvailable,
    bandwidthAvailable,
    burnSun: BigInt(energyBurn + bandwidthBurn),
    feeLimitSun,
  };
}

export interface UnsignedTx {
  txID: string;
  raw_data: unknown;
  raw_data_hex: string;
  visible?: boolean;
}

/**
 * Confirm an unsigned transaction is exactly "send `amount` USDT from `from` to
 * `to`": the id is the hash of the bytes being signed, and those bytes carry
 * the sender, the USDT contract and the expected call data, each once.
 */
export async function verifyUsdtTransfer(tx: UnsignedTx, from: string, to: string, amount: bigint): Promise<void> {
  const raw = tx.raw_data_hex.toLowerCase();
  const txid = toHex(await sha256(fromHex(raw)));
  if (txid !== String(tx.txID).toLowerCase()) throw new Error("Transaction id does not match its contents");

  const callData = TRANSFER_SELECTOR + (await encodeTransferParams(to, amount));
  const expected: Array<[string, string]> = [
    ["sender", await addressToHex(from)],
    ["USDT contract", await addressToHex(USDT_CONTRACT)],
    ["recipient and amount", callData],
  ];
  for (const [what, hex] of expected) {
    const first = raw.indexOf(hex);
    if (first < 0) throw new Error(`Transaction from TronGrid is missing the expected ${what}`);
    if (raw.indexOf(hex, first + 1) >= 0) throw new Error(`Transaction from TronGrid repeats the ${what}`);
  }
  // A TriggerSmartContract carrying one transfer() call is well under 400 bytes.
  if (raw.length / 2 > 400) throw new Error("Transaction from TronGrid is larger than a single USDT transfer");
}

/**
 * Ask TronGrid to build an unsigned USDT transfer, then check locally that what
 * came back really is that transfer before anything is shown to the device.
 */
export async function buildUsdtTransfer(
  from: string,
  to: string,
  amount: bigint,
  feeLimitSun: number
): Promise<UnsignedTx> {
  const parameter = await encodeTransferParams(to, amount);
  const res = await post("/wallet/triggersmartcontract", {
    owner_address: from,
    contract_address: USDT_CONTRACT,
    function_selector: "transfer(address,uint256)",
    parameter,
    fee_limit: feeLimitSun,
    call_value: 0,
    visible: true,
  });
  if (!res?.result?.result || !res?.transaction?.raw_data_hex) {
    throw new Error(`TronGrid could not build the transfer: ${decodeMessage(res?.result?.message) || "no reason"}`);
  }
  const tx: UnsignedTx = res.transaction;
  await verifyUsdtTransfer(tx, from, to, amount);
  return tx;
}

export async function broadcast(tx: UnsignedTx, signature: Uint8Array): Promise<string> {
  if (signature.length !== 65) throw new Error(`Device returned a ${signature.length}-byte signature, expected 65`);
  const res = await post("/wallet/broadcasttransaction", { ...tx, signature: [toHex(signature)] });
  if (!res?.result) {
    throw new Error(`Network rejected the transaction: ${res?.code ?? ""} ${decodeMessage(res?.message)}`.trim());
  }
  return res.txid ?? tx.txID;
}
