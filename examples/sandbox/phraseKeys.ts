/**
 * Turning a recovery phrase into a file of public keys.
 *
 * This is the only module that ever touches a recovery phrase. It derives the account-level public keys a scan needs
 * and nothing else: no private key, and neither the phrase nor the password, is kept or written out. A public key can
 * list addresses; it cannot sign or move funds.
 */
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";

import * as finder from "./addressFinder";

export const FILE_FORMAT = "address-finder-public-keys";

/** Addresses prepared for the one built-in pattern whose address number is hardened (it needs a key per address). */
export const HARDENED_ADDRESSES = 200;

export const LABEL_SINGLE = "Recovery phrase";
export const LABEL_WITHOUT_PASSWORD = "Without the password";
export const LABEL_WITH_PASSWORD = "With the password";

export interface PublicKeysWallet {
  label: string;
  /** Extended public key for each hardened path, e.g. "m/44'/195'/0'": "xpub…". */
  keys: Record<string, string>;
}

export interface PublicKeysFile {
  format: typeof FILE_FORMAT;
  version: 1;
  created: string;
  /** Every built-in path pattern is included for accounts 0 … accounts-1. */
  accounts: number;
  /** Patterns whose address number is hardened are included for addresses 0 … addresses-1. */
  addresses: number;
  wallets: PublicKeysWallet[];
}

/** Lower-cases, trims and single-spaces the words, the way BIP39 expects them. */
export function normalizePhrase(text: string): string {
  return text
    .normalize("NFKD")
    .toLowerCase()
    .split(/\s+/)
    .filter((word) => word.length > 0)
    .join(" ");
}

export interface PhraseCheck {
  ok: boolean;
  wordCount: number;
  /** Why the phrase cannot be used, in words meant for the person typing it. */
  problem?: string;
}

export function checkPhrase(text: string): PhraseCheck {
  const normalized = normalizePhrase(text);
  const words = normalized ? normalized.split(" ") : [];
  const wordCount = words.length;
  if (wordCount === 0) return { ok: false, wordCount, problem: "Enter the recovery phrase." };
  const unknown = words
    .map((word, n) => (wordlist.includes(word) ? "" : `word ${n + 1} (“${word}”)`))
    .filter((entry) => entry.length > 0);
  if (unknown.length) {
    return {
      ok: false,
      wordCount,
      problem: `Not in the standard word list: ${unknown.join(", ")}. Check the spelling.`,
    };
  }
  if (![12, 15, 18, 21, 24].includes(wordCount)) {
    return {
      ok: false,
      wordCount,
      problem: `A recovery phrase has 12, 15, 18, 21 or 24 words. This one has ${wordCount}.`,
    };
  }
  if (!validateMnemonic(normalized, wordlist)) {
    return {
      ok: false,
      wordCount,
      problem:
        "Every word is valid, but the phrase's built-in check does not add up. A word is wrong or out of order, or this is not a standard (BIP39) phrase: a few wallets, Electrum for one, use their own kind.",
    };
  }
  return { ok: true, wordCount };
}

/**
 * Derives the extended public key at each hardened prefix. Private material exists only inside this call and is
 * zeroed before it returns (as far as JavaScript allows: the phrase and password strings themselves cannot be erased).
 */
function derivePublicKeys(phrase: string, passphrase: string, prefixes: number[][]): Record<string, string> {
  const seed = mnemonicToSeedSync(phrase, passphrase);
  const root = HDKey.fromMasterSeed(seed);
  // Hardened ancestors (purpose, coin type) are shared by many prefixes, so derive each once.
  const nodes = new Map<string, HDKey>();
  const keys: Record<string, string> = {};
  try {
    for (const prefix of prefixes) {
      let node = root;
      let key = "";
      for (const index of prefix) {
        key += `/${index}`;
        let child = nodes.get(key);
        if (!child) {
          child = node.deriveChild(index);
          nodes.set(key, child);
        }
        node = child;
      }
      keys[finder.pathToString(prefix)] = node.publicExtendedKey;
    }
  } finally {
    nodes.forEach((node) => node.wipePrivateData());
    root.wipePrivateData();
    seed.fill(0);
  }
  return keys;
}

export interface BuildOptions {
  /** Accounts 0 … accounts-1 are prepared for every pattern. */
  accounts: number;
  /** Addresses prepared for patterns whose address number is hardened. Defaults to HARDENED_ADDRESSES. */
  addresses?: number;
  templates?: finder.PathTemplate[];
  now?: Date;
}

/**
 * Builds the public-keys file for a phrase. With a password, two wallets are prepared, because a "password" kept with
 * a phrase is sometimes part of the wallet (a BIP39 passphrase) and sometimes only an app's unlock code that plays no
 * part in the addresses: the first wallet is the words alone, the second is the words with the password.
 */
export function buildPublicKeysFile(phraseText: string, password: string, options: BuildOptions): PublicKeysFile {
  const check = checkPhrase(phraseText);
  if (!check.ok) throw new Error(check.problem);
  if (!Number.isInteger(options.accounts) || options.accounts < 1 || options.accounts > 1000) {
    throw new Error("Accounts to prepare must be a whole number from 1 to 1000.");
  }
  const phrase = normalizePhrase(phraseText);
  const templates = options.templates || finder.standardTemplates().concat(finder.unusualTemplates());
  const addresses = options.addresses || HARDENED_ADDRESSES;
  const prefixes = finder.scanPrefixes(templates, { accounts: options.accounts, addresses });
  const wallets: PublicKeysWallet[] = [
    { label: password ? LABEL_WITHOUT_PASSWORD : LABEL_SINGLE, keys: derivePublicKeys(phrase, "", prefixes) },
  ];
  if (password) wallets.push({ label: LABEL_WITH_PASSWORD, keys: derivePublicKeys(phrase, password, prefixes) });
  return {
    format: FILE_FORMAT,
    version: 1,
    created: (options.now || new Date()).toISOString(),
    accounts: options.accounts,
    addresses,
    wallets,
  };
}

const PATH_RE = /^m(\/\d{1,10}'?)*$/;
const XPUB_RE = /^xpub[1-9A-HJ-NP-Za-km-z]{107}$/;

/** Reads and checks a public-keys file. Refuses anything that carries private keys. */
export function parsePublicKeysFile(text: string): PublicKeysFile {
  const notOurs = "This is not a public-keys file made by the recovery phrase page.";
  let data: any;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error(notOurs);
  }
  if (!data || typeof data !== "object" || data.format !== FILE_FORMAT) throw new Error(notOurs);
  if (data.version !== 1) throw new Error("This public-keys file was made by a newer version of this tool.");
  const wholeNumber = (n: unknown) => typeof n === "number" && Number.isInteger(n) && n >= 1;
  if (!wholeNumber(data.accounts) || !wholeNumber(data.addresses)) throw new Error(notOurs);
  if (!Array.isArray(data.wallets) || data.wallets.length < 1 || data.wallets.length > 8) throw new Error(notOurs);
  const wallets: PublicKeysWallet[] = data.wallets.map((wallet: any) => {
    if (!wallet || typeof wallet.label !== "string" || !wallet.keys || typeof wallet.keys !== "object") {
      throw new Error(notOurs);
    }
    const keys: Record<string, string> = {};
    for (const path of Object.keys(wallet.keys)) {
      const xpub = wallet.keys[path];
      if (typeof xpub === "string" && /^[a-z]prv/i.test(xpub)) {
        throw new Error(
          "This file contains PRIVATE keys. Do not load it here or anywhere online. It was not made by this tool."
        );
      }
      if (!PATH_RE.test(path) || typeof xpub !== "string" || !XPUB_RE.test(xpub)) {
        throw new Error(`The public-keys file is damaged: the entry for ${path.slice(0, 40)} is not a public key.`);
      }
      keys[path] = xpub;
    }
    if (Object.keys(keys).length === 0) throw new Error(notOurs);
    return { label: wallet.label.slice(0, 60), keys };
  });
  return {
    format: FILE_FORMAT,
    version: 1,
    created: String(data.created || ""),
    accounts: data.accounts,
    addresses: data.addresses,
    wallets,
  };
}

/** A key source for the scan that answers from one wallet of a public-keys file. */
export function fileKeySource(wallet: PublicKeysWallet): finder.PublicKeySource {
  return {
    getPublicKeys: async (msgs) =>
      msgs.map((msg) => {
        const path = finder.pathToString(msg.addressNList);
        const xpub = wallet.keys[path];
        if (!xpub) throw new finder.PathUnavailable(`${path} is not in the public-keys file`);
        return { xpub };
      }),
  };
}

export interface PreviewAddress {
  what: string;
  path: string;
  address: string;
}

/** The first address of each standard path, so a person can recognise the wallet before using the file. */
export async function previewAddresses(wallet: PublicKeysWallet): Promise<PreviewAddress[]> {
  const result = await finder.scan({
    device: fileKeySource(wallet),
    templates: finder.standardTemplates(),
    range: { accounts: 1, addresses: 1 },
  });
  const out: PreviewAddress[] = [];
  for (let k = 0; k < result.count; k++) {
    if (result.chain[k] !== 0) continue;
    const t = finder.keyTemplate(result, k);
    out.push({
      what: t.label,
      path: finder.pathToString(finder.keyPath(result, k)),
      address: finder.keyAddress(result, k, t.format),
    });
  }
  return out;
}
