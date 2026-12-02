/**
 * Address Finder engine.
 *
 * Lists the addresses a hardware wallet can produce for Bitcoin, Ethereum and Tron, across every derivation path
 * pattern we know of, and tells whether a given address belongs to the wallet.
 *
 * How it works: for any hardened path, the device can export an "extended public key". From that one key, every
 * non-hardened public key below it can be computed without the device. So the device is asked for one extended public
 * key per account, and all addresses below it are computed here. A public key can be written as an address in six
 * ways (four Bitcoin formats, Ethereum, Tron); all six are checked when matching.
 *
 * Nothing in this module uses the network, and it never sees private keys or the recovery phrase.
 */
import { schnorr, secp256k1 } from "@noble/curves/secp256k1";
import { hmac } from "@noble/hashes/hmac";
import { ripemd160 } from "@noble/hashes/ripemd160";
import { keccak_256 } from "@noble/hashes/sha3";
import { sha256 } from "@noble/hashes/sha256";
import { sha512 } from "@noble/hashes/sha512";
import { bech32, bech32m, createBase58check } from "@scure/base";
import { HDKey } from "@scure/bip32";

const HARDENED = 0x80000000;
const MAX_DEPTH = 10;
/** Upper bound on keys held in memory by one scan (about 72 bytes each). */
export const MAX_KEYS = 1000000;

const base58check = createBase58check(sha256);
const Point = secp256k1.ProjectivePoint;

/*
 * ── Address formats ────────────────────────────────────────────────────────────────────────────────────────────────
 */

export type AddressFormat = "btc-p2pkh" | "btc-p2sh-p2wpkh" | "btc-p2wpkh" | "btc-p2tr" | "eth" | "tron";

export const ADDRESS_FORMATS: AddressFormat[] = [
  "btc-p2pkh",
  "btc-p2sh-p2wpkh",
  "btc-p2wpkh",
  "btc-p2tr",
  "eth",
  "tron",
];

export const FORMAT_LABEL: Record<AddressFormat, string> = {
  "btc-p2pkh": "Bitcoin Legacy (1…)",
  "btc-p2sh-p2wpkh": "Bitcoin SegWit (3…)",
  "btc-p2wpkh": "Bitcoin Native SegWit (bc1q…)",
  "btc-p2tr": "Bitcoin Taproot (bc1p…)",
  eth: "Ethereum (0x…)",
  tron: "Tron (T…)",
};

/** Plain-ASCII names, used in downloaded files so that spreadsheet programs do not garble them. */
export const FORMAT_NAME: Record<AddressFormat, string> = {
  "btc-p2pkh": "Bitcoin Legacy (P2PKH)",
  "btc-p2sh-p2wpkh": "Bitcoin SegWit (P2SH-P2WPKH)",
  "btc-p2wpkh": "Bitcoin Native SegWit (P2WPKH)",
  "btc-p2tr": "Bitcoin Taproot (P2TR)",
  eth: "Ethereum",
  tron: "Tron",
};

function concatBytes(prefix: number[], body: Uint8Array): Uint8Array {
  const out = new Uint8Array(prefix.length + body.length);
  out.set(prefix, 0);
  out.set(body, prefix.length);
  return out;
}

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
  return out;
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function hash160(data: Uint8Array): Uint8Array {
  return ripemd160(sha256(data));
}

/** The script hash of a single-key SegWit address wrapped in P2SH (the "3…" form of a key). */
function p2shOfKeyHash(keyHash: Uint8Array): Uint8Array {
  return hash160(concatBytes([0x00, 0x14], keyHash));
}

/** BIP341 key-path output key for an x-only public key (no script tree). Returns null in the ~2^-128 invalid case. */
function taprootOutputKey(xOnly: Uint8Array): Uint8Array | null {
  try {
    const tweak = schnorr.utils.bytesToNumberBE(schnorr.utils.taggedHash("TapTweak", xOnly));
    const internal = schnorr.utils.lift_x(schnorr.utils.bytesToNumberBE(xOnly));
    return schnorr.utils.pointToBytes(internal.add(Point.BASE.multiply(tweak)));
  } catch (e) {
    return null;
  }
}

export function encodeP2PKH(keyHash: Uint8Array): string {
  return base58check.encode(concatBytes([0x00], keyHash));
}

export function encodeP2SH(scriptHash: Uint8Array): string {
  return base58check.encode(concatBytes([0x05], scriptHash));
}

export function encodeP2WPKH(keyHash: Uint8Array): string {
  return bech32.encode("bc", [0].concat(bech32.toWords(keyHash)));
}

export function encodeP2TR(outputKey: Uint8Array): string {
  return bech32m.encode("bc", [1].concat(bech32m.toWords(outputKey)));
}

/** EIP-55 mixed-case checksum encoding. */
export function encodeEth(hash20: Uint8Array): string {
  const lower = toHex(hash20);
  const digest = keccak_256(new TextEncoder().encode(lower));
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    const nibble = (digest[i >> 1] >> (i % 2 === 0 ? 4 : 0)) & 0x0f;
    out += nibble >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

/** A Tron address is the same 20 bytes as an Ethereum address, written in Base58Check with prefix 0x41. */
export function encodeTron(hash20: Uint8Array): string {
  return base58check.encode(concatBytes([0x41], hash20));
}

/*
 * ── Derivation path templates ──────────────────────────────────────────────────────────────────────────────────────
 *
 * A template is a BIP32 path where some positions are placeholders:
 *   a = account number (0 … accounts-1)
 *   c = chain (0 = receiving, 1 = change)
 *   i = address number (0 … addresses-1)
 * A trailing ' marks a hardened position.
 */

type PathVariable = "a" | "c" | "i";

interface Segment {
  hardened: boolean;
  fixed?: number;
  variable?: PathVariable;
}

export type TemplateGroup = "bitcoin" | "ethereum" | "tron" | "custom";

export interface PathTemplate {
  /** Normalised pattern, e.g. m/44'/0'/a'/c/i */
  pattern: string;
  /** What uses this path, in plain words. */
  label: string;
  group: TemplateGroup;
  /** True for paths mainstream wallets use; false for legacy, unusual and wrong-chain paths. */
  standard: boolean;
  /** The address format normally used on this path. */
  format: AddressFormat;
  segments: Segment[];
  /** Distinguishes two templates with the same pattern but different ranges. Defaults to the pattern. */
  id?: string;
  /** Which accounts and addresses to cover, when not simply the scan's range. */
  extent?: (range: ScanRange) => Extent;
}

/** Accounts a0 … a1-1 and addresses 0 … i1-1. */
export interface Extent {
  a0: number;
  a1: number;
  i1: number;
}

export function extentOf(t: PathTemplate, range: ScanRange): Extent {
  return t.extent ? t.extent(range) : { a0: 0, a1: range.accounts, i1: range.addresses };
}

export interface ScanRange {
  /** Accounts 0 … accounts-1 are scanned. */
  accounts: number;
  /** Addresses 0 … addresses-1 are scanned in every account and chain. */
  addresses: number;
}

const SEGMENT_RE = /^(\d+|[aci])(['hH])?$/;

function segmentToString(s: Segment): string {
  return (s.variable ?? String(s.fixed)) + (s.hardened ? "'" : "");
}

export function parseTemplate(pattern: string): { pattern: string; segments: Segment[] } {
  const parts = pattern.trim().split("/");
  if (parts.length < 2 || parts[0].trim().toLowerCase() !== "m") {
    throw new Error(`"${pattern}" is not a derivation path: it must start with m/`);
  }
  if (parts.length - 1 > MAX_DEPTH) throw new Error(`"${pattern}" is too long (at most ${MAX_DEPTH} levels)`);
  const seen = new Set<string>();
  const segments = parts.slice(1).map((raw): Segment => {
    const m = SEGMENT_RE.exec(raw.trim());
    if (!m) throw new Error(`"${raw}" in "${pattern}" must be a number or one of the letters a, c, i`);
    const hardened = m[2] !== undefined;
    if (/^\d+$/.test(m[1])) {
      const fixed = Number(m[1]);
      if (fixed >= HARDENED) throw new Error(`"${raw}" in "${pattern}" is too large`);
      return { hardened, fixed };
    }
    if (seen.has(m[1])) throw new Error(`the letter "${m[1]}" appears twice in "${pattern}"`);
    seen.add(m[1]);
    return { hardened, variable: m[1] as PathVariable };
  });
  return { pattern: "m/" + segments.map(segmentToString).join("/"), segments };
}

function template(
  pattern: string,
  label: string,
  group: TemplateGroup,
  format: AddressFormat,
  standard: boolean,
  extra: { id?: string; extent?: (range: ScanRange) => Extent } = {}
): PathTemplate {
  return { ...parseTemplate(pattern), label, group, format, standard, ...extra };
}

/** Accounts TronLink, Ledger and similar wallets reach when each extra wallet is a new account number. */
export const TRON_DEEP_ACCOUNTS = 1000;
/** Addresses checked in each of those further accounts. */
export const TRON_DEEP_ADDRESSES = 5;

/** The paths mainstream wallets use for the three supported coins. */
export function standardTemplates(): PathTemplate[] {
  return [
    template("m/44'/195'/a'/0/i", "Tron: TronLink, Trust, Ledger, KeepKey and most others", "tron", "tron", true),
    template("m/44'/0'/a'/c/i", "Bitcoin Legacy (BIP44)", "bitcoin", "btc-p2pkh", true),
    template("m/49'/0'/a'/c/i", "Bitcoin SegWit (BIP49)", "bitcoin", "btc-p2sh-p2wpkh", true),
    template("m/84'/0'/a'/c/i", "Bitcoin Native SegWit (BIP84)", "bitcoin", "btc-p2wpkh", true),
    template("m/86'/0'/a'/c/i", "Bitcoin Taproot (BIP86)", "bitcoin", "btc-p2tr", true),
    template("m/44'/60'/a'/0/i", "Ethereum: MetaMask, Trezor, Ledger Live, KeepKey", "ethereum", "eth", true),
    template("m/44'/60'/a'/i", "Ethereum: Ledger legacy, MyEtherWallet", "ethereum", "eth", true),
  ];
}

/**
 * Legacy, unusual and wrong-chain paths. A key found here still belongs to the wallet; it just was not derived the
 * way mainstream wallets do it today. Wrong-chain paths matter when coins were sent to an address that a wallet
 * generated for a different coin.
 */
export function unusualTemplates(): PathTemplate[] {
  const out: PathTemplate[] = [
    // Tron and Ethereum variants
    template("m/44'/195'/a'/1/i", "Tron, change chain", "tron", "tron", false),
    template("m/44'/195'/a'/i", "Tron, four-level path", "tron", "tron", false),
    template("m/44'/195'/a'", "Tron, account-level key", "tron", "tron", false),
    // Wallets that add each new wallet as a new account number reach far beyond the scan's account range. This
    // continues the main Tron path from where the range stops, up to account 999, at the first few addresses.
    template(
      "m/44'/195'/a'/0/i",
      `Tron, further accounts up to ${TRON_DEEP_ACCOUNTS - 1} (extra wallets in TronLink, Ledger and others)`,
      "tron",
      "tron",
      false,
      {
        id: "m/44'/195'/a'/0/i#further",
        extent: (r) => ({
          a0: r.accounts,
          a1: Math.max(r.accounts, TRON_DEEP_ACCOUNTS),
          i1: Math.min(r.addresses, TRON_DEEP_ADDRESSES),
        }),
      }
    ),
    // Some wallets harden every level. Each such key has to be derived separately, so a small fixed range.
    template("m/44'/195'/a'/0'/i'", "Tron, every level hardened", "tron", "tron", false, {
      extent: () => ({ a0: 0, a1: 5, i1: 20 }),
    }),
    template("m/44'/195'/a'/0/i'", "Tron, hardened address number", "tron", "tron", false, {
      extent: () => ({ a0: 0, a1: 5, i1: 20 }),
    }),
    template("m/44'/60'/a'/1/i", "Ethereum, change chain", "ethereum", "eth", false),
    template("m/44'/60'/a'", "Ethereum, account-level key", "ethereum", "eth", false),
    template("m/44'/61'/a'/0/i", "Ethereum Classic path", "ethereum", "eth", false),
    template("m/44'/60'/160720'/0'/i", "Ethereum Classic, Ledger legacy", "ethereum", "eth", false),
    template("m/44'/137'/a'/0/i", "Rootstock (RSK) path", "ethereum", "eth", false),
    template("m/44'/714'/a'/0/i", "BNB path", "ethereum", "eth", false),
    // Pre-BIP44 Bitcoin layouts
    template("m/a'/c/i", "Bitcoin, pre-BIP44 wallets (MultiBit HD, BRD, Hive)", "bitcoin", "btc-p2pkh", false),
    template("m/0/c/i", "Bitcoin, root-level account (old mobile wallets)", "bitcoin", "btc-p2pkh", false),
    template("m/c/i", "Bitcoin, root-level chains", "bitcoin", "btc-p2pkh", false),
    template("m/i", "Bitcoin, root-level keys", "bitcoin", "btc-p2pkh", false),
    template("m/0'/c'/i'", "Bitcoin Core style (all hardened)", "bitcoin", "btc-p2pkh", false),
  ];
  // Other coins whose addresses share Bitcoin's key type. Bitcoin sent to one of these by mistake lands on the
  // Bitcoin form of the same key.
  const purposes: Array<[number, AddressFormat, string]> = [
    [44, "btc-p2pkh", "Legacy"],
    [49, "btc-p2sh-p2wpkh", "SegWit"],
    [84, "btc-p2wpkh", "Native SegWit"],
    [86, "btc-p2tr", "Taproot"],
  ];
  const coins: Array<[number, string, number[]]> = [
    [1, "Testnet", [44, 49, 84, 86]],
    [2, "Litecoin", [44, 49, 84]],
    [3, "Dogecoin", [44]],
    [5, "Dash", [44]],
    [145, "Bitcoin Cash", [44]],
    [156, "Bitcoin Gold", [44, 49, 84]],
    [236, "Bitcoin SV", [44]],
  ];
  for (const [coinType, coinName, coinPurposes] of coins) {
    for (const [purpose, format, purposeName] of purposes) {
      if (!coinPurposes.includes(purpose)) continue;
      out.push(
        template(`m/${purpose}'/${coinType}'/a'/c/i`, `${coinName} path, ${purposeName}`, "bitcoin", format, false)
      );
    }
  }
  return out;
}

/** Parses user-supplied templates, one per line. Lines that fail to parse are reported, not silently dropped. */
export function customTemplates(text: string): { templates: PathTemplate[]; errors: string[] } {
  const templates: PathTemplate[] = [];
  const errors: string[] = [];
  for (const line of text.split(/[\r\n,;]+/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      templates.push({
        ...parseTemplate(trimmed),
        label: "Custom path",
        group: "custom",
        format: "btc-p2pkh",
        standard: false,
      });
    } catch (e) {
      errors.push(e instanceof Error ? e.message : String(e));
    }
  }
  return { templates, errors };
}

/** Drops templates whose pattern already appeared earlier in the list. */
export function dedupeTemplates(list: PathTemplate[]): PathTemplate[] {
  const seen = new Set<string>();
  return list.filter((t) => {
    const id = t.id || t.pattern;
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
}

function hasVariable(t: PathTemplate, v: PathVariable): boolean {
  return t.segments.some((s) => s.variable === v);
}

export function templateKeyCount(t: PathTemplate, range: ScanRange): number {
  const e = extentOf(t, range);
  let n = 1;
  for (const s of t.segments) {
    if (s.variable === "a") n *= Math.max(0, e.a1 - e.a0);
    else if (s.variable === "c") n *= 2;
    else if (s.variable === "i") n *= Math.max(0, e.i1);
  }
  return n;
}

/** The loop bounds for each variable: [start, end). A variable the template does not use runs once, at 0. */
function loopBounds(t: PathTemplate, range: ScanRange, only?: (v: PathVariable) => boolean) {
  const e = extentOf(t, range);
  const use = (v: PathVariable) => hasVariable(t, v) && (!only || only(v));
  const aStart = hasVariable(t, "a") ? e.a0 : 0;
  return {
    aStart,
    aEnd: use("a") ? e.a1 : hasVariable(t, "a") ? Math.max(aStart, Math.min(e.a1, aStart + 1)) : 1,
    cEnd: use("c") ? 2 : 1,
    iEnd: use("i") ? e.i1 : hasVariable(t, "i") ? Math.min(1, e.i1) : 1,
  };
}

function concretePath(t: PathTemplate, a: number, c: number, i: number): number[] {
  return t.segments.map((s) => {
    const value = s.variable === undefined ? (s.fixed as number) : s.variable === "a" ? a : s.variable === "c" ? c : i;
    return s.hardened ? value + HARDENED : value;
  });
}

/** Number of leading path elements up to and including the last hardened one: the part only the device can derive. */
function hardenedPrefixLength(t: PathTemplate): number {
  let length = 0;
  t.segments.forEach((s, idx) => {
    if (s.hardened) length = idx + 1;
  });
  return length;
}

export function pathToString(path: number[]): string {
  return "m" + path.map((n) => "/" + (n >= HARDENED ? `${n - HARDENED}'` : `${n}`)).join("");
}

export function countKeys(templates: PathTemplate[], range: ScanRange): number {
  return templates.reduce((sum, t) => sum + templateKeyCount(t, range), 0);
}

export interface ScanPlan {
  /** Public keys the scan will compute. */
  keys: number;
  /** Requests the device has to answer (one per distinct hardened prefix). */
  deviceCalls: number;
}

/**
 * Every distinct hardened prefix a scan of these templates and range asks its key source for. These are exactly the
 * keys that have to be exported ahead of time when the scan runs from a file instead of a device.
 */
export function scanPrefixes(templates: PathTemplate[], range: ScanRange): number[][] {
  const prefixes = new Map<string, number[]>();
  for (const t of templates) {
    const prefixLength = hardenedPrefixLength(t);
    const inPrefix = (v: PathVariable) => t.segments.slice(0, prefixLength).some((s) => s.variable === v);
    if (templateKeyCount(t, range) === 0) continue;
    const b = loopBounds(t, range, inPrefix);
    for (let a = b.aStart; a < b.aEnd; a++) {
      for (let c = 0; c < b.cEnd; c++) {
        for (let i = 0; i < b.iEnd; i++) {
          const prefix = concretePath(t, a, c, i).slice(0, prefixLength);
          prefixes.set(prefix.join("/"), prefix);
        }
      }
    }
  }
  return Array.from(prefixes.values());
}

export function planScan(templates: PathTemplate[], range: ScanRange): ScanPlan {
  return { keys: countKeys(templates, range), deviceCalls: scanPrefixes(templates, range).length };
}

/*
 * ── Scanning ───────────────────────────────────────────────────────────────────────────────────────────────────────
 */

/** The one device capability the scan needs. KeepKeyHDWallet satisfies it. */
export interface PublicKeySource {
  getPublicKeys(
    msg: Array<{ addressNList: number[]; curve: string; coin: string; showDisplay?: boolean; scriptType?: any }>
  ): Promise<Array<{ xpub: string } | null> | null>;
}

export interface ScanProgress {
  /** Keys computed so far. */
  done: number;
  total: number;
  /** Device requests answered so far. */
  deviceCalls: number;
  template: PathTemplate;
}

export interface ScanOptions {
  device: PublicKeySource;
  templates: PathTemplate[];
  range: ScanRange;
  onProgress?: (progress: ScanProgress) => void;
  /** Checked between steps; return true to stop the scan (it then rejects with ScanCancelled). */
  shouldCancel?: () => boolean;
  /** Name of the wallet being scanned, recorded on every run. Used when several wallets are scanned together. */
  source?: string;
}

export interface TemplateRun {
  template: PathTemplate;
  /** Keys this template should produce for the chosen range. */
  planned: number;
  /** Keys actually computed. Less than planned only if `error` is set. */
  scanned: number;
  /** Set when the key source could not supply this path; the template was then skipped from that point. */
  error?: string;
  /** Which wallet this run belongs to, when several were scanned together. */
  source?: string;
}

export interface ScanResult {
  range: ScanRange;
  runs: TemplateRun[];
  /** Number of keys stored. */
  count: number;
  deviceCalls: number;
  // Per-key storage, indexed 0 … count-1.
  templateIndex: Uint16Array;
  account: Uint32Array;
  chain: Uint8Array;
  index: Uint32Array;
  /** HASH160 of the compressed public key, 20 bytes per key. */
  keyHash: Uint8Array;
  /** Last 20 bytes of Keccak-256 of the uncompressed public key, 20 bytes per key. */
  ethHash: Uint8Array;
  /** X coordinate of the public key, 32 bytes per key. */
  xOnly: Uint8Array;
}

export class ScanCancelled extends Error {
  constructor() {
    super("Scan cancelled");
    this.name = "ScanCancelled";
  }
}

/**
 * Thrown by a key source that simply does not have the requested path (a public-keys file prepared for fewer
 * accounts, say). The pattern is skipped from that point and reported; the rest of the scan continues.
 */
export class PathUnavailable extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PathUnavailable";
  }
}

/** Firmware "Failure" replies arrive as plain event objects, not Error instances. */
function firmwareFailure(e: unknown): { code?: number; message?: string } | undefined {
  const event = e as { message_type?: unknown; message?: { code?: number; message?: string } } | null;
  if (event && typeof event === "object" && event.message_type === "FAILURE" && event.message) return event.message;
  return undefined;
}

export function describeError(e: unknown): string {
  const failure = firmwareFailure(e);
  if (failure) return `The device refused the request${failure.message ? `: ${failure.message}` : ""}`;
  if (e instanceof Error) return e.message;
  if (typeof e === "string") return e;
  try {
    return JSON.stringify(e);
  } catch (_) {
    return String(e);
  }
}

/**
 * Device refusals after which continuing is pointless. Codes are the Trezor-family FailureType values: 4 action
 * cancelled, 5 PIN expected, 6 PIN cancelled, 7 PIN invalid, 11 not initialised, 12 PIN mismatch, 99 firmware error.
 */
const FATAL_FAILURE_CODES = [4, 5, 6, 7, 11, 12, 99];

/** Any other refusal concerns only the path that was asked for: that pattern is skipped and reported. */
function isPathLevelFailure(e: unknown): boolean {
  // The name is checked as well, in case a build step rewrites classes in a way that breaks instanceof for errors.
  if (e instanceof PathUnavailable || (e as { name?: unknown } | null)?.name === "PathUnavailable") return true;
  const failure = firmwareFailure(e);
  return !!failure && !FATAL_FAILURE_CODES.includes(failure.code as number);
}

const nextTick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

export async function scan(options: ScanOptions): Promise<ScanResult> {
  const { device, templates, range, onProgress, shouldCancel, source } = options;
  if (!Number.isInteger(range.accounts) || range.accounts < 1)
    throw new Error("Accounts must be a whole number, 1 or more");
  if (!Number.isInteger(range.addresses) || range.addresses < 1)
    throw new Error("Addresses must be a whole number, 1 or more");
  if (range.accounts >= HARDENED || range.addresses >= HARDENED) throw new Error("Range is too large");
  if (templates.length > 0xffff) throw new Error("Too many path patterns");

  const total = countKeys(templates, range);
  if (total > MAX_KEYS) {
    throw new Error(
      `This range needs ${total.toLocaleString()} keys, more than the ${MAX_KEYS.toLocaleString()} one scan can hold. Lower the accounts or addresses.`
    );
  }

  const result: ScanResult = {
    range: { ...range },
    runs: [],
    count: 0,
    deviceCalls: 0,
    templateIndex: new Uint16Array(total),
    account: new Uint32Array(total),
    chain: new Uint8Array(total),
    index: new Uint32Array(total),
    keyHash: new Uint8Array(total * 20),
    ethHash: new Uint8Array(total * 20),
    xOnly: new Uint8Array(total * 32),
  };

  const checkCancel = () => {
    if (shouldCancel && shouldCancel()) throw new ScanCancelled();
  };

  // One device request per distinct hardened prefix, shared across templates.
  const prefixNodes = new Map<string, HDKey>();
  const nodeForPrefix = async (prefix: number[]): Promise<HDKey> => {
    const key = prefix.join("/");
    const cached = prefixNodes.get(key);
    if (cached) return cached;
    checkCancel();
    const reply = await device.getPublicKeys([
      { addressNList: prefix, curve: "secp256k1", coin: "Bitcoin", scriptType: "p2pkh", showDisplay: false },
    ]);
    result.deviceCalls++;
    const xpub = reply && reply[0] ? reply[0].xpub : undefined;
    if (!xpub) throw new Error(`The device returned no public key for ${pathToString(prefix)}`);
    const node = HDKey.fromExtendedKey(xpub);
    // Guard against a key for some other path being returned: depth and child number are part of the xpub.
    const expectedIndex = prefix.length ? prefix[prefix.length - 1] : 0;
    if (node.depth !== prefix.length || node.index !== expectedIndex) {
      throw new Error(`The device returned a key that does not belong to ${pathToString(prefix)}`);
    }
    prefixNodes.set(key, node);
    return node;
  };

  // Children of the same parent are requested in a row, so the parent is prepared once and each child then costs one
  // HMAC and one curve multiplication (BIP32 public derivation: child = parent + HMAC-SHA512(chain code, parent || i)·G).
  let parentKey = "";
  let parent:
    | { point: InstanceType<typeof Point>; chainCode: Uint8Array; data: Uint8Array; view: DataView }
    | undefined;
  /** Returns the uncompressed public key (0x04, X, Y) at a path, or null for the ~2^-127 indices BIP32 says to skip. */
  const publicKeyFor = async (path: number[], prefixLength: number): Promise<Uint8Array | null> => {
    const prefix = await nodeForPrefix(path.slice(0, prefixLength));
    if (path.length === prefixLength)
      return prefix.publicKey ? Point.fromHex(prefix.publicKey).toRawBytes(false) : null;
    const parentPath = path.slice(0, path.length - 1);
    const key = parentPath.join("/");
    if (key !== parentKey || !parent) {
      let node = prefix;
      for (let d = prefixLength; d < parentPath.length; d++) node = node.deriveChild(parentPath[d]);
      if (!node.publicKey || !node.chainCode) throw new Error(`No public key for ${pathToString(parentPath)}`);
      const data = new Uint8Array(37);
      data.set(node.publicKey, 0);
      parent = {
        point: Point.fromHex(node.publicKey),
        chainCode: node.chainCode,
        data,
        view: new DataView(data.buffer),
      };
      parentKey = key;
    }
    parent.view.setUint32(33, path[path.length - 1], false);
    const digest = hmac(sha512, parent.chainCode, parent.data);
    try {
      return parent.point
        .add(Point.BASE.multiply(schnorr.utils.bytesToNumberBE(digest.subarray(0, 32))))
        .toRawBytes(false);
    } catch (e) {
      return null; // tweak out of range, or the sum is the point at infinity
    }
  };

  const compressed = new Uint8Array(33);
  let firstRefusal: unknown;
  let lastYield = Date.now();
  for (let ti = 0; ti < templates.length; ti++) {
    const t = templates[ti];
    const run: TemplateRun = { template: t, planned: templateKeyCount(t, range), scanned: 0, source };
    result.runs.push(run);
    const prefixLength = hardenedPrefixLength(t);
    const b = loopBounds(t, range);
    try {
      for (let a = b.aStart; a < b.aEnd; a++) {
        for (let c = 0; c < b.cEnd; c++) {
          for (let i = 0; i < b.iEnd; i++) {
            const publicKey = await publicKeyFor(concretePath(t, a, c, i), prefixLength);
            if (!publicKey) continue;
            const k = result.count++;
            result.templateIndex[k] = ti;
            result.account[k] = a;
            result.chain[k] = c;
            result.index[k] = i;
            const x = publicKey.subarray(1, 33);
            compressed[0] = 0x02 | (publicKey[64] & 1);
            compressed.set(x, 1);
            result.keyHash.set(hash160(compressed), k * 20);
            result.ethHash.set(keccak_256(publicKey.subarray(1)).subarray(12), k * 20);
            result.xOnly.set(x, k * 32);
            run.scanned++;

            if (Date.now() - lastYield > 40) {
              if (onProgress) onProgress({ done: result.count, total, deviceCalls: result.deviceCalls, template: t });
              await nextTick();
              lastYield = Date.now();
              checkCancel();
            }
          }
        }
      }
    } catch (e) {
      if (!isPathLevelFailure(e)) throw e;
      run.error = describeError(e);
      parent = undefined;
      if (firstRefusal === undefined) firstRefusal = e;
    }
  }
  // If the device refused every single pattern, the problem is the device, not the paths.
  if (result.count === 0 && firstRefusal !== undefined) throw firstRefusal;
  if (onProgress && templates.length) {
    onProgress({
      done: result.count,
      total,
      deviceCalls: result.deviceCalls,
      template: templates[templates.length - 1],
    });
  }
  return result;
}

/*
 * ── Reading results ────────────────────────────────────────────────────────────────────────────────────────────────
 */

export function keyTemplate(result: ScanResult, k: number): PathTemplate {
  return result.runs[result.templateIndex[k]].template;
}

/** Where a key sits on its path, in words: "account 0, receiving, address 5". */
export function keyPosition(result: ScanResult, k: number): string {
  const t = keyTemplate(result, k);
  const parts: string[] = [];
  if (hasVariable(t, "a")) parts.push(`account ${result.account[k]}`);
  if (hasVariable(t, "c")) parts.push(result.chain[k] === 0 ? "receiving" : "change");
  if (hasVariable(t, "i")) parts.push(`address ${result.index[k]}`);
  return parts.join(", ");
}

/** The wallet a key belongs to, when several wallets were scanned together. */
export function keySource(result: ScanResult, k: number): string | undefined {
  return result.runs[result.templateIndex[k]].source;
}

/** Joins the results of scanning several wallets with the same templates and range into one. */
export function mergeResults(results: ScanResult[]): ScanResult {
  if (results.length === 1) return results[0];
  const count = results.reduce((sum, r) => sum + r.count, 0);
  const merged: ScanResult = {
    range: { ...results[0].range },
    runs: [],
    count,
    deviceCalls: results.reduce((sum, r) => sum + r.deviceCalls, 0),
    templateIndex: new Uint16Array(count),
    account: new Uint32Array(count),
    chain: new Uint8Array(count),
    index: new Uint32Array(count),
    keyHash: new Uint8Array(count * 20),
    ethHash: new Uint8Array(count * 20),
    xOnly: new Uint8Array(count * 32),
  };
  let offset = 0;
  for (const r of results) {
    const firstRun = merged.runs.length;
    merged.runs.push(...r.runs);
    for (let k = 0; k < r.count; k++) merged.templateIndex[offset + k] = r.templateIndex[k] + firstRun;
    merged.account.set(r.account.subarray(0, r.count), offset);
    merged.chain.set(r.chain.subarray(0, r.count), offset);
    merged.index.set(r.index.subarray(0, r.count), offset);
    merged.keyHash.set(r.keyHash.subarray(0, r.count * 20), offset * 20);
    merged.ethHash.set(r.ethHash.subarray(0, r.count * 20), offset * 20);
    merged.xOnly.set(r.xOnly.subarray(0, r.count * 32), offset * 32);
    offset += r.count;
  }
  if (merged.runs.length > 0xffff) throw new Error("Too many path patterns");
  return merged;
}

export function keyPath(result: ScanResult, k: number): number[] {
  return concretePath(keyTemplate(result, k), result.account[k], result.chain[k], result.index[k]);
}

export function keyAddress(result: ScanResult, k: number, format: AddressFormat): string {
  const keyHash = result.keyHash.subarray(k * 20, k * 20 + 20);
  switch (format) {
    case "btc-p2pkh":
      return encodeP2PKH(keyHash);
    case "btc-p2sh-p2wpkh":
      return encodeP2SH(p2shOfKeyHash(keyHash));
    case "btc-p2wpkh":
      return encodeP2WPKH(keyHash);
    case "btc-p2tr": {
      const outputKey = taprootOutputKey(result.xOnly.subarray(k * 32, k * 32 + 32));
      return outputKey ? encodeP2TR(outputKey) : "";
    }
    case "eth":
      return encodeEth(result.ethHash.subarray(k * 20, k * 20 + 20));
    case "tron":
      return encodeTron(result.ethHash.subarray(k * 20, k * 20 + 20));
  }
}

/** Index of the key at an exact template position, or -1. */
export function findKey(result: ScanResult, pattern: string, a: number, c: number, i: number): number {
  const ti = result.runs.findIndex((r) => r.template.pattern === pattern);
  if (ti < 0) return -1;
  for (let k = 0; k < result.count; k++) {
    if (result.templateIndex[k] === ti && result.account[k] === a && result.chain[k] === c && result.index[k] === i) {
      return k;
    }
  }
  return -1;
}

function csvCell(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

export const CSV_HEADER_STANDARD = "coin,derivation,path,address_type,address";
export const CSV_HEADER_ALL =
  "derivation,path,usual_address_type,bitcoin_legacy,bitcoin_segwit,bitcoin_native_segwit,bitcoin_taproot,ethereum,tron";

function hasSources(result: ScanResult): boolean {
  return result.runs.some((r) => r.source !== undefined);
}

/** The header line for a download; a leading wallet column is added when several wallets were scanned. */
export function csvHeader(result: ScanResult, allFormats: boolean): string {
  return (hasSources(result) ? "wallet," : "") + (allFormats ? CSV_HEADER_ALL : CSV_HEADER_STANDARD);
}

function csvLine(result: ScanResult, k: number, cells: string[]): string {
  return (hasSources(result) ? [keySource(result, k) || ""].concat(cells) : cells).map(csvCell).join(",");
}

/** One line listing the address normally used on this key's path. */
export function csvRowStandard(result: ScanResult, k: number): string {
  const t = keyTemplate(result, k);
  return csvLine(result, k, [
    t.group,
    t.label,
    pathToString(keyPath(result, k)),
    FORMAT_NAME[t.format],
    keyAddress(result, k, t.format),
  ]);
}

/** One line listing this key in all six address formats. */
export function csvRowAll(result: ScanResult, k: number): string {
  const t = keyTemplate(result, k);
  return csvLine(
    result,
    k,
    [t.label, pathToString(keyPath(result, k)), FORMAT_NAME[t.format]].concat(
      ADDRESS_FORMATS.map((f) => keyAddress(result, k, f))
    )
  );
}

/*
 * ── Addresses to look for ──────────────────────────────────────────────────────────────────────────────────────────
 */

type PayloadKind = "keyHash" | "scriptHash" | "ethHash" | "taproot";

interface Candidate {
  kind: PayloadKind;
  bytes: Uint8Array;
  /** The format the wallet key would be written in to produce this address; undefined for other chains. */
  format?: AddressFormat;
}

export interface Target {
  /** Exactly what was typed. */
  input: string;
  /** False when the text is not an address we can search for. */
  searchable: boolean;
  /** What kind of address it is, or why it cannot be searched. */
  description: string;
  /** Something the user should double-check, e.g. a capitalisation checksum that does not add up. */
  warning?: string;
  candidates: Candidate[];
}

const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{25,36}$/;
const BECH32_RE = /^([a-z]{2,5})1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{6,}$/;

/** Base58Check version bytes of other chains that share Bitcoin's key type. */
const OTHER_BASE58_VERSIONS: Record<number, { name: string; kinds: PayloadKind[] }> = {
  0x30: { name: "Litecoin address", kinds: ["keyHash"] },
  0x32: { name: "Litecoin script address", kinds: ["scriptHash"] },
  0x1e: { name: "Dogecoin address", kinds: ["keyHash"] },
  0x16: { name: "Dogecoin script address", kinds: ["scriptHash"] },
  0x4c: { name: "Dash address", kinds: ["keyHash"] },
  0x10: { name: "Dash script address", kinds: ["scriptHash"] },
  0x26: { name: "Bitcoin Gold address", kinds: ["keyHash"] },
  0x17: { name: "Bitcoin Gold script address", kinds: ["scriptHash"] },
  0x6f: { name: "Bitcoin testnet address", kinds: ["keyHash"] },
  0xc4: { name: "Bitcoin testnet script address", kinds: ["scriptHash"] },
};

const OTHER_BECH32_PREFIXES: Record<string, string> = {
  tb: "Bitcoin testnet",
  bcrt: "Bitcoin regtest",
  ltc: "Litecoin",
  tltc: "Litecoin testnet",
};

function unsearchable(input: string, description: string): Target {
  return { input, searchable: false, description, candidates: [] };
}

function parseBech32(input: string): Target | undefined {
  const lower = input.toLowerCase();
  if (input !== lower && input !== input.toUpperCase()) return undefined; // mixed case is never valid bech32
  const m = BECH32_RE.exec(lower);
  if (!m) return undefined;
  const prefix = m[1];
  if (prefix !== "bc" && !OTHER_BECH32_PREFIXES[prefix]) return undefined;
  const coin = prefix === "bc" ? "Bitcoin" : OTHER_BECH32_PREFIXES[prefix];

  const tryDecode = (codec: typeof bech32) => {
    try {
      return codec.decode(lower as `${string}1${string}`);
    } catch (e) {
      return undefined;
    }
  };
  const v0 = tryDecode(bech32);
  const v1 = v0 ? undefined : tryDecode(bech32m);
  const decoded = v0 || v1;
  if (!decoded || decoded.words.length < 1) {
    return unsearchable(input, `Looks like a ${coin} address, but its checksum does not add up. Check for a typo.`);
  }
  const version = decoded.words[0];
  let program: Uint8Array;
  try {
    program = bech32.fromWords(decoded.words.slice(1));
  } catch (e) {
    return unsearchable(input, `Looks like a ${coin} address, but it is malformed. Check for a typo.`);
  }
  if (version === 0 && v0 && program.length === 20) {
    return {
      input,
      searchable: true,
      description: `${coin} Native SegWit address`,
      candidates: [{ kind: "keyHash", bytes: program, format: prefix === "bc" ? "btc-p2wpkh" : undefined }],
    };
  }
  if (version === 0 && v0 && program.length === 32) {
    return unsearchable(
      input,
      `${coin} script address (multi-signature or contract). It is not controlled by a single key, so it cannot be matched to a wallet.`
    );
  }
  if (version === 1 && v1 && program.length === 32) {
    return {
      input,
      searchable: true,
      description: `${coin} Taproot address`,
      candidates: [{ kind: "taproot", bytes: program, format: prefix === "bc" ? "btc-p2tr" : undefined }],
    };
  }
  return unsearchable(input, `Looks like a ${coin} address, but of a type this tool does not know.`);
}

function parseBase58(input: string): Target | undefined {
  if (!BASE58_RE.test(input)) return undefined;
  let decoded: Uint8Array;
  try {
    decoded = base58check.decode(input);
  } catch (e) {
    return unsearchable(input, "Looks like an address, but its checksum does not add up. Check for a typo.");
  }
  if (decoded.length !== 21) return undefined;
  const version = decoded[0];
  const body = decoded.subarray(1);
  if (version === 0x41) {
    return {
      input,
      searchable: true,
      description: "Tron address (holds TRX and Tron tokens such as USDT)",
      candidates: [{ kind: "ethHash", bytes: body, format: "tron" }],
    };
  }
  if (version === 0x00) {
    return {
      input,
      searchable: true,
      description: "Bitcoin Legacy address",
      candidates: [{ kind: "keyHash", bytes: body, format: "btc-p2pkh" }],
    };
  }
  if (version === 0x05) {
    return {
      input,
      searchable: true,
      description: "Bitcoin SegWit or script address",
      warning:
        "A 3… address can be found only if it is an ordinary single-key SegWit address, not a multi-signature one.",
      candidates: [{ kind: "scriptHash", bytes: body, format: "btc-p2sh-p2wpkh" }],
    };
  }
  const other = OTHER_BASE58_VERSIONS[version];
  const kinds: PayloadKind[] = other ? other.kinds : ["keyHash", "scriptHash"];
  return {
    input,
    searchable: true,
    description: other ? other.name : "Address from another blockchain",
    warning: "Not a Bitcoin, Ethereum or Tron address. It is searched by its underlying key only.",
    candidates: kinds.map((kind) => ({ kind, bytes: body })),
  };
}

function parseHex(input: string): Target | undefined {
  if (/^(0x)?[0-9a-fA-F]{40}$/.test(input)) {
    const body = input.replace(/^0x/, "");
    const bytes = fromHex(body.toLowerCase());
    const mixedCase = body !== body.toLowerCase() && body !== body.toUpperCase();
    return {
      input,
      searchable: true,
      description: "Ethereum address (holds ETH and Ethereum tokens such as USDT)",
      warning:
        mixedCase && encodeEth(bytes) !== "0x" + body
          ? "The capital letters in this address do not match its built-in checksum, which usually means a typo."
          : undefined,
      candidates: [{ kind: "ethHash", bytes, format: "eth" }],
    };
  }
  if (/^(0x)?41[0-9a-fA-F]{40}$/.test(input)) {
    return {
      input,
      searchable: true,
      description: "Tron address in hexadecimal form",
      candidates: [{ kind: "ethHash", bytes: fromHex(input.slice(-40).toLowerCase()), format: "tron" }],
    };
  }
  return undefined;
}

export function parseTarget(raw: string): Target {
  const input = raw.trim();
  const bare = input.replace(/^(bitcoin|ethereum|tron):/i, "").split("?")[0];
  const parsed = parseHex(bare) || parseBech32(bare) || parseBase58(bare);
  if (parsed) return { ...parsed, input };
  return unsearchable(input, "Not recognised as a Bitcoin, Ethereum or Tron address.");
}

/** Splits free text into addresses (whitespace, commas or semicolons between them) and parses each once. */
export function parseTargets(text: string): Target[] {
  const seen = new Set<string>();
  const out: Target[] = [];
  for (const token of text.split(/[\s,;]+/)) {
    const trimmed = token.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(parseTarget(trimmed));
  }
  return out;
}

/*
 * ── Matching ───────────────────────────────────────────────────────────────────────────────────────────────────────
 */

export interface Match {
  target: Target;
  /** Index of the wallet key in the scan result. */
  key: number;
  /** The format this key is written in to give the target address; undefined for other-chain targets. */
  format?: AddressFormat;
}

interface Wanted {
  byHex: Map<string, Array<{ target: Target; candidate: Candidate }>>;
  /** First four bytes of every wanted value, to reject non-matches without building strings. */
  prefixes: Set<number>;
}

function wantedFor(targets: Target[], kind: PayloadKind): Wanted {
  const wanted: Wanted = { byHex: new Map(), prefixes: new Set() };
  for (const target of targets) {
    for (const candidate of target.candidates) {
      if (candidate.kind !== kind) continue;
      const hex = toHex(candidate.bytes);
      const list = wanted.byHex.get(hex) || [];
      list.push({ target, candidate });
      wanted.byHex.set(hex, list);
      wanted.prefixes.add(new DataView(candidate.bytes.buffer, candidate.bytes.byteOffset, 4).getUint32(0));
    }
  }
  return wanted;
}

/**
 * Finds every scanned key that produces one of the target addresses, in any of the six formats. Searching for a
 * Taproot address has to compute one elliptic-curve multiplication per key, so it reports progress.
 */
export async function findMatches(
  result: ScanResult,
  targets: Target[],
  onProgress?: (done: number, total: number) => void
): Promise<Match[]> {
  const matches: Match[] = [];
  const keyHash = wantedFor(targets, "keyHash");
  const scriptHash = wantedFor(targets, "scriptHash");
  const ethHash = wantedFor(targets, "ethHash");
  const taproot = wantedFor(targets, "taproot");

  const check = (wanted: Wanted, bytes: Uint8Array, k: number) => {
    if (!wanted.prefixes.has(new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0))) return;
    const hits = wanted.byHex.get(toHex(bytes));
    if (hits) for (const hit of hits) matches.push({ target: hit.target, key: k, format: hit.candidate.format });
  };

  let lastYield = Date.now();
  for (let k = 0; k < result.count; k++) {
    const hash = result.keyHash.subarray(k * 20, k * 20 + 20);
    if (keyHash.prefixes.size) check(keyHash, hash, k);
    if (scriptHash.prefixes.size) check(scriptHash, p2shOfKeyHash(hash), k);
    if (ethHash.prefixes.size) check(ethHash, result.ethHash.subarray(k * 20, k * 20 + 20), k);
    if (taproot.prefixes.size) {
      const outputKey = taprootOutputKey(result.xOnly.subarray(k * 32, k * 32 + 32));
      if (outputKey) check(taproot, outputKey, k);
    }
    if ((k & 0xff) === 0 && Date.now() - lastYield > 40) {
      if (onProgress) onProgress(k, result.count);
      await nextTick();
      lastYield = Date.now();
    }
  }
  return matches;
}

/*
 * ── Checking our arithmetic against the device ─────────────────────────────────────────────────────────────────────
 */

/** Address requests the device can answer itself. All optional: firmware differs in what it supports. */
export interface AddressSource {
  btcGetAddress?(msg: { addressNList: number[]; coin: string; scriptType: any; showDisplay?: boolean }): Promise<any>;
  ethGetAddress?(msg: { addressNList: number[]; showDisplay?: boolean }): Promise<any>;
  tronGetAddress?(msg: { addressNList: number[]; showDisplay?: boolean }): Promise<any>;
}

const BTC_SCRIPT_TYPE: Partial<Record<AddressFormat, string>> = {
  "btc-p2pkh": "p2pkh",
  "btc-p2sh-p2wpkh": "p2sh-p2wpkh",
  "btc-p2wpkh": "p2wpkh",
  "btc-p2tr": "p2tr",
};

/** Asks the device itself for the address at a path, optionally showing it on the device screen. */
export async function deviceAddress(
  device: AddressSource,
  path: number[],
  format: AddressFormat,
  showDisplay: boolean
): Promise<string> {
  let reply: unknown;
  if (format === "eth") {
    if (!device.ethGetAddress) throw new Error("This device cannot show Ethereum addresses");
    reply = await device.ethGetAddress({ addressNList: path, showDisplay });
  } else if (format === "tron") {
    if (!device.tronGetAddress) throw new Error("This device cannot show Tron addresses");
    reply = await device.tronGetAddress({ addressNList: path, showDisplay });
  } else {
    if (!device.btcGetAddress) throw new Error("This device cannot show Bitcoin addresses");
    reply = await device.btcGetAddress({
      addressNList: path,
      coin: "Bitcoin",
      scriptType: BTC_SCRIPT_TYPE[format],
      showDisplay,
    });
  }
  if (typeof reply !== "string" || !reply) throw new Error("The device returned no address");
  return reply;
}

export function sameAddress(a: string, b: string, format: AddressFormat): boolean {
  // Hex and bech32 are case-insensitive; Base58 is not.
  return format === "eth" || format === "btc-p2wpkh" || format === "btc-p2tr"
    ? a.toLowerCase() === b.toLowerCase()
    : a === b;
}

export interface CrossCheck {
  path: string;
  format: AddressFormat;
  /** The address computed here from the exported public key. */
  computed: string;
  /** The address the device reported for the same path, if it answered. */
  device?: string;
  status: "agree" | "DISAGREE" | "unavailable";
  /** Why the device did not answer. */
  detail?: string;
}

/**
 * For every standard path pattern, asks the device for its own address at the first and the last scanned position
 * and compares with what was computed here. "DISAGREE" means the list must not be trusted.
 */
export async function crossCheck(device: AddressSource, result: ScanResult): Promise<CrossCheck[]> {
  const checks: CrossCheck[] = [];
  for (const run of result.runs) {
    const t = run.template;
    if (!t.standard || run.error || run.scanned === 0) continue;
    const last = {
      a: hasVariable(t, "a") ? result.range.accounts - 1 : 0,
      c: hasVariable(t, "c") ? 1 : 0,
      i: hasVariable(t, "i") ? result.range.addresses - 1 : 0,
    };
    const positions = [{ a: 0, c: 0, i: 0 }];
    if (last.a || last.c || last.i) positions.push(last);
    for (const p of positions) {
      const k = findKey(result, t.pattern, p.a, p.c, p.i);
      if (k < 0) continue;
      const path = keyPath(result, k);
      const computed = keyAddress(result, k, t.format);
      const check: CrossCheck = { path: pathToString(path), format: t.format, computed, status: "unavailable" };
      try {
        check.device = await deviceAddress(device, path, t.format, false);
        check.status = sameAddress(check.device, computed, t.format) ? "agree" : "DISAGREE";
      } catch (e) {
        check.detail = describeError(e);
      }
      checks.push(check);
    }
  }
  return checks;
}
