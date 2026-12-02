import { ripemd160 } from "@noble/hashes/ripemd160";
import { sha256 } from "@noble/hashes/sha256";
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";

import * as finder from "./addressFinder";
// Reference addresses produced by the Python library bip_utils, which shares no code with the JavaScript libraries
// the engine uses. Three wallets (one behind a passphrase), every path pattern, all six address formats.
import * as reference from "./json/addressFinderVectors.json";

// The full path list now includes Tron accounts up to 999, so scans in these tests take longer than jest's default.
jest.setTimeout(120000);

const ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
// The recovery phrase the repository's KeepKey emulator tests load (integration/src).
const ALCOHOL = "alcohol woman abuse must during monitor noble actual mixed trade anger aisle";

const RANGE: finder.ScanRange = { accounts: 3, addresses: 6 };

/** A stand-in for the hardware wallet: answers public-key requests from a recovery phrase held in memory. */
function softwareDevice(mnemonic: string, passphrase = "") {
  const root = HDKey.fromMasterSeed(mnemonicToSeedSync(mnemonic, passphrase));
  const requested: string[] = [];
  const xpub = (path: number[]) => path.reduce((node, n) => node.deriveChild(n), root).publicExtendedKey;
  return {
    requested,
    xpub,
    async getPublicKeys(msgs: Array<{ addressNList: number[] }>) {
      return msgs.map((m) => {
        requested.push(finder.pathToString(m.addressNList));
        return { xpub: xpub(m.addressNList) };
      });
    },
  };
}

const allTemplates = () => finder.standardTemplates().concat(finder.unusualTemplates());

function indexByPath(result: finder.ScanResult): Map<string, number> {
  const out = new Map<string, number>();
  for (let k = 0; k < result.count; k++) out.set(finder.pathToString(finder.keyPath(result, k)), k);
  return out;
}

async function matchOne(result: finder.ScanResult, address: string) {
  const targets = finder.parseTargets(address);
  const matches = await finder.findMatches(result, targets);
  return matches.map((m) => ({ path: finder.pathToString(finder.keyPath(result, m.key)), format: m.format }));
}

const H = 0x80000000;

describe("the device stand-in", () => {
  it("exports the same public keys the KeepKey emulator does for the same recovery phrase", () => {
    // Expected values are the ones recorded in integration/src/bitcoin/bitcoin.ts.
    const device = softwareDevice(ALCOHOL);
    expect(device.xpub([H + 44, H + 0, H + 0])).toEqual(
      "xpub6D1weXBcFAo8CqBbpP4TbH5sxQH8ZkqC5pDEvJ95rNNBZC9zrKmZP2fXMuve7ZRBe18pWQQsGg68jkq24mZchHwYENd8cCiSb71u3KD4AFH"
    );
    expect(device.xpub([H + 49, H + 0, H + 0])).toEqual(
      "xpub6DExuxjQ16sWy5TF4KkLV65YGqCJ5pyv7Ej7d9yJNAXz7C1M9intqszXfaNZG99KsDJdQ29wUKBTZHZFXUaPbKTZ5Z6f4yowNvAQ8fEJw2G"
    );
    expect(device.xpub([H + 0, H + 0, H + 0])).toEqual(
      "xpub6Bge9YGd4gjuSaNXdQi4vgvK8iErStBKbESBzAs6tVHBBpsqeCHEVBVgQE7P3W53XKR454adsrg3mccVCzGzcTyVEq9a3QhHsLcs65Tck9U"
    );
  });
});

describe("addresses", () => {
  it.each(reference.wallets.map((w, n) => [n, w.passphrase ? "with a passphrase" : "no passphrase"]))(
    "agree with the independent reference implementation (wallet %i, %s)",
    async (n) => {
      const wallet = reference.wallets[n as number];
      const result = await finder.scan({
        device: softwareDevice(wallet.mnemonic, wallet.passphrase),
        templates: allTemplates(),
        range: RANGE,
      });
      for (const run of result.runs) {
        expect(run.error).toBeUndefined();
        expect(run.scanned).toEqual(run.planned);
      }
      const byPath = indexByPath(result);
      const vectors = wallet.vectors as Record<string, Record<finder.AddressFormat, string>>;
      expect(Object.keys(vectors).length).toBeGreaterThan(20);
      for (const [path, expected] of Object.entries(vectors)) {
        const k = byPath.get(path);
        expect(k).toBeDefined();
        const got = Object.fromEntries(
          finder.ADDRESS_FORMATS.map((f) => [f, finder.keyAddress(result, k as number, f)])
        );
        expect({ path, ...got }).toEqual({ path, ...expected });
      }
    }
  );

  it("match the published BIP44, BIP49, BIP84 and BIP86 test vectors and the well-known Ethereum and Tron ones", async () => {
    const result = await finder.scan({
      device: softwareDevice(ABANDON),
      templates: finder.standardTemplates(),
      range: RANGE,
    });
    const byPath = indexByPath(result);
    const at = (path: string, format: finder.AddressFormat) =>
      finder.keyAddress(result, byPath.get(path) as number, format);
    expect(at("m/44'/0'/0'/0/0", "btc-p2pkh")).toEqual("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA");
    expect(at("m/49'/0'/0'/0/0", "btc-p2sh-p2wpkh")).toEqual("37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf");
    expect(at("m/84'/0'/0'/0/0", "btc-p2wpkh")).toEqual("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    expect(at("m/84'/0'/0'/0/1", "btc-p2wpkh")).toEqual("bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
    expect(at("m/84'/0'/0'/1/0", "btc-p2wpkh")).toEqual("bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el");
    expect(at("m/86'/0'/0'/0/0", "btc-p2tr")).toEqual("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");
    expect(at("m/86'/0'/0'/0/1", "btc-p2tr")).toEqual("bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh");
    expect(at("m/86'/0'/0'/1/0", "btc-p2tr")).toEqual("bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7");
    expect(at("m/44'/60'/0'/0/0", "eth")).toEqual("0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
    expect(at("m/44'/195'/0'/0/0", "tron")).toEqual("TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH");
  });
});

describe("looking for an address", () => {
  let result: finder.ScanResult;
  beforeAll(async () => {
    result = await finder.scan({ device: softwareDevice(ALCOHOL), templates: allTemplates(), range: RANGE });
  });

  it("finds the addresses the KeepKey emulator reports for this recovery phrase", async () => {
    // Expected values are the ones recorded in integration/src/bitcoin and integration/src/ethereum.
    expect(await matchOne(result, "1FH6ehAd5ZFXCM1cLGzHxK1s4dGdq1JusM")).toEqual([
      { path: "m/44'/0'/0'/0/0", format: "btc-p2pkh" },
    ]);
    expect(await matchOne(result, "3AnYTd2FGxJLNKL1AzxfW3FJMntp9D2KKX")).toEqual([
      { path: "m/49'/0'/0'/0/0", format: "btc-p2sh-p2wpkh" },
    ]);
    expect(await matchOne(result, "0x3f2329C9ADFbcCd9A84f52c906E936A42dA18CB8")).toEqual([
      { path: "m/44'/60'/0'/0/0", format: "eth" },
    ]);
  });

  it("ignores capitalisation where the address format does", async () => {
    expect(await matchOne(result, "0x3f2329c9adfbccd9a84f52c906e936a42da18cb8")).toHaveLength(1);
    expect(await matchOne(result, "3F2329C9ADFBCCD9A84F52C906E936A42DA18CB8")).toHaveLength(1);
    const nativeSegwit = finder.keyAddress(result, indexByPath(result).get("m/84'/0'/1'/1/3") as number, "btc-p2wpkh");
    expect(await matchOne(result, nativeSegwit.toUpperCase())).toEqual([
      { path: "m/84'/0'/1'/1/3", format: "btc-p2wpkh" },
    ]);
  });

  it("finds coins of other chains by their underlying key", async () => {
    // Litecoin and Dash addresses from the emulator tests: same keys, different address prefix.
    expect(await matchOne(result, "MFoQRU1KQq365Sy3cXhix3ygycEU4YWB1V")).toEqual([
      { path: "m/49'/2'/0'/0/0", format: undefined },
    ]);
    expect(await matchOne(result, "XxKhGNv6ECbqVswm9KYcLPQnyWgZ86jJ6Q")).toEqual([
      { path: "m/44'/5'/0'/0/0", format: undefined },
    ]);
  });

  it("finds an address written in a format its path does not normally use", async () => {
    const byPath = indexByPath(result);
    const ethKey = byPath.get("m/44'/60'/0'/0/0") as number;
    const tronKey = byPath.get("m/44'/195'/2'/0/5") as number;
    const segwitKey = byPath.get("m/84'/0'/0'/0/0") as number;
    // A Tron address made from an Ethereum-path key (what importing a MetaMask key into a Tron wallet gives).
    expect(await matchOne(result, finder.keyAddress(result, ethKey, "tron"))).toEqual([
      { path: "m/44'/60'/0'/0/0", format: "tron" },
    ]);
    expect(await matchOne(result, finder.keyAddress(result, tronKey, "eth"))).toEqual([
      { path: "m/44'/195'/2'/0/5", format: "eth" },
    ]);
    expect(await matchOne(result, finder.keyAddress(result, segwitKey, "btc-p2tr"))).toEqual([
      { path: "m/84'/0'/0'/0/0", format: "btc-p2tr" },
    ]);
    expect(await matchOne(result, finder.keyAddress(result, segwitKey, "btc-p2pkh"))).toEqual([
      { path: "m/84'/0'/0'/0/0", format: "btc-p2pkh" },
    ]);
    // Tron's hexadecimal form of the same address.
    const hexForm = "41" + finder.keyAddress(result, tronKey, "eth").slice(2);
    expect(await matchOne(result, hexForm)).toEqual([{ path: "m/44'/195'/2'/0/5", format: "tron" }]);
    expect(await matchOne(result, "0x" + hexForm)).toEqual([{ path: "m/44'/195'/2'/0/5", format: "tron" }]);
  });

  it("reports nothing for addresses that are not in the wallet", async () => {
    // The USDT contract on Tron, the Bitcoin genesis address and a burn address: valid, but nobody's wallet key here.
    const text =
      "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa 0x000000000000000000000000000000000000dEaD";
    const targets = finder.parseTargets(text);
    expect(targets.every((t) => t.searchable)).toBe(true);
    expect(await finder.findMatches(result, targets)).toEqual([]);
  });

  it("does not find addresses beyond the scanned range or behind a different passphrase", async () => {
    const wider = await finder.scan({
      device: softwareDevice(ALCOHOL),
      templates: finder.standardTemplates(),
      range: { accounts: 4, addresses: 7 },
    });
    const beyond = finder.keyAddress(wider, indexByPath(wider).get("m/44'/195'/3'/0/6") as number, "tron");
    expect(await matchOne(result, beyond)).toEqual([]);

    const hidden = await finder.scan({
      device: softwareDevice(ALCOHOL, "another passphrase"),
      templates: finder.standardTemplates(),
      range: RANGE,
    });
    const hiddenAddress = finder.keyAddress(hidden, indexByPath(hidden).get("m/44'/195'/0'/0/0") as number, "tron");
    expect(await matchOne(result, hiddenAddress)).toEqual([]);
  });
});

describe("reading addresses typed by a person", () => {
  it("recognises each supported kind", () => {
    const kinds = (s: string) => finder.parseTarget(s).candidates.map((c) => c.format);
    expect(kinds("TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH")).toEqual(["tron"]);
    expect(kinds("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA")).toEqual(["btc-p2pkh"]);
    expect(kinds("37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf")).toEqual(["btc-p2sh-p2wpkh"]);
    expect(kinds("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")).toEqual(["btc-p2wpkh"]);
    expect(kinds("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")).toEqual(["btc-p2tr"]);
    expect(kinds("0x9858EfFD232B4033E47d90003D41EC34EcaEda94")).toEqual(["eth"]);
    expect(kinds("bitcoin:1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA?amount=0.1")).toEqual(["btc-p2pkh"]);
  });

  it("rejects typos instead of searching for the wrong thing", () => {
    for (const typo of [
      "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdJ", // last character changed
      "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabB",
      "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyv",
      "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcs",
    ]) {
      const target = finder.parseTarget(typo);
      expect(target.searchable).toBe(false);
      expect(target.description).toMatch(/typo/);
    }
  });

  it("warns when an Ethereum address has the wrong capitalisation checksum but still searches for it", () => {
    const target = finder.parseTarget("0x9858effD232B4033E47d90003D41EC34EcaEda94");
    expect(target.searchable).toBe(true);
    expect(target.warning).toMatch(/typo/);
    expect(finder.parseTarget("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").warning).toBeUndefined();
    expect(finder.parseTarget("0x9858effd232b4033e47d90003d41ec34ecaeda94").warning).toBeUndefined();
  });

  it("explains what it cannot search for", () => {
    // A pay-to-script-hash SegWit address (BIP173 example) is not a single key.
    const script = finder.parseTarget("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3");
    expect(script.searchable).toBe(false);
    expect(script.description).toMatch(/single key/);
    for (const junk of [
      "hello",
      "0x1234",
      "xpub6D1weXBcFAo8CqBbpP4TbH5sxQH8ZkqC5pDEvJ95rNNBZC9zrKmZP2fXMuve7ZRBe18p",
      "cosmos1qypqxpq9qcrsszg2pvxq6rs0zqg3yyc5lzv7xu",
    ]) {
      expect(finder.parseTarget(junk).searchable).toBe(false);
    }
  });

  it("splits a pasted list and drops repeats", () => {
    const list = finder.parseTargets(
      " TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH,\n1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA; TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH\n\n"
    );
    expect(list.map((t) => t.input)).toEqual([
      "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH",
      "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
    ]);
  });
});

describe("path patterns", () => {
  it("parse and normalise", () => {
    expect(finder.parseTemplate(" m/44h/0H/a'/c/i ").pattern).toEqual("m/44'/0'/a'/c/i");
    expect(finder.parseTemplate("M/0").pattern).toEqual("m/0");
  });

  it("reject malformed input with a readable reason", () => {
    expect(() => finder.parseTemplate("44'/0'/0'")).toThrow(/must start with m\//);
    expect(() => finder.parseTemplate("m/44'/x/0")).toThrow(/number or one of the letters/);
    expect(() => finder.parseTemplate("m/a'/a/i")).toThrow(/appears twice/);
    expect(() => finder.parseTemplate("m/2147483648'")).toThrow(/too large/);
    const custom = finder.customTemplates("m/44'/999'/a'/0/i\nnot a path\n\nm/1'/i");
    expect(custom.templates.map((t) => t.pattern)).toEqual(["m/44'/999'/a'/0/i", "m/1'/i"]);
    expect(custom.errors).toHaveLength(1);
  });

  it("have no duplicates in the built-in lists", () => {
    const patterns = allTemplates().map((t) => t.id || t.pattern);
    expect(new Set(patterns).size).toEqual(patterns.length);
    expect(finder.dedupeTemplates(allTemplates().concat(finder.standardTemplates()))).toHaveLength(patterns.length);
  });

  it("count keys and device requests before scanning", async () => {
    // Standard patterns, 3 accounts: one request per account for Tron, each of four Bitcoin types, and Ethereum
    // (its two patterns share the account key).
    const plan = finder.planScan(finder.standardTemplates(), RANGE);
    expect(plan.deviceCalls).toEqual(3 * 6);
    expect(plan.keys).toEqual(3 * 6 + 4 * 3 * 2 * 6 + 3 * 6 + 3 * 6);
    const device = softwareDevice(ABANDON);
    const result = await finder.scan({ device, templates: finder.standardTemplates(), range: RANGE });
    expect(result.count).toEqual(plan.keys);
    expect(result.deviceCalls).toEqual(plan.deviceCalls);
    expect(new Set(device.requested).size).toEqual(device.requested.length);
    // Only hardened account-level keys are ever requested from the device.
    expect(device.requested.every((p) => /^m\/\d+'\/\d+'\/\d+'$/.test(p))).toBe(true);

    const full = finder.planScan(allTemplates(), RANGE);
    const fullDevice = softwareDevice(ABANDON);
    const fullResult = await finder.scan({ device: fullDevice, templates: allTemplates(), range: RANGE });
    expect(fullResult.count).toEqual(full.keys);
    expect(fullResult.deviceCalls).toEqual(full.deviceCalls);
  });
});

describe("a scan", () => {
  it("skips a path pattern the device refuses and still completes the rest", async () => {
    const inner = softwareDevice(ABANDON);
    const device = {
      async getPublicKeys(msgs: Array<{ addressNList: number[] }>) {
        if (msgs[0].addressNList[0] === H + 86) {
          throw { message_type: "FAILURE", message: { code: 9, message: "Invalid path" } };
        }
        return inner.getPublicKeys(msgs);
      },
    };
    const result = await finder.scan({ device, templates: finder.standardTemplates(), range: RANGE });
    const taproot = result.runs.find((r) => r.template.pattern === "m/86'/0'/a'/c/i") as finder.TemplateRun;
    expect(taproot.error).toMatch(/Invalid path/);
    expect(taproot.scanned).toEqual(0);
    for (const run of result.runs.filter((r) => r !== taproot)) {
      expect(run.error).toBeUndefined();
      expect(run.scanned).toEqual(run.planned);
    }
    expect(indexByPath(result).has("m/84'/0'/2'/1/5")).toBe(true);
  });

  it("treats any refusal that is not about the PIN or the device as a refusal of that path", async () => {
    const inner = softwareDevice(ABANDON);
    const device = {
      async getPublicKeys(msgs: Array<{ addressNList: number[] }>) {
        if (msgs[0].addressNList[1] === H + 195) {
          throw { message_type: "FAILURE", message: { code: 1, message: "Unexpected message" } };
        }
        return inner.getPublicKeys(msgs);
      },
    };
    const result = await finder.scan({ device, templates: finder.standardTemplates(), range: RANGE });
    expect(result.runs.filter((r) => r.error).map((r) => r.template.pattern)).toEqual(["m/44'/195'/a'/0/i"]);
    expect(result.count).toEqual(finder.planScan(finder.standardTemplates(), RANGE).keys - 18);
  });

  it("stops when the device refuses every pattern, rather than reporting an empty wallet", async () => {
    const refusing = {
      getPublicKeys: () => Promise.reject({ message_type: "FAILURE", message: { code: 9, message: "Not allowed" } }),
    };
    await expect(
      finder.scan({ device: refusing, templates: finder.standardTemplates(), range: RANGE })
    ).rejects.toMatchObject({ message: { message: "Not allowed" } });
  });

  it("derives children exactly as the BIP32 library does, including at the largest index", async () => {
    const device = softwareDevice(ALCOHOL);
    const root = HDKey.fromExtendedKey(device.xpub([]));
    const { templates, errors } = finder.customTemplates("m/7'/2147483647/i\nm/7'/c/i\nm/i");
    expect(errors).toEqual([]);
    const result = await finder.scan({ device, templates, range: { accounts: 1, addresses: 150 } });
    expect(result.count).toEqual(150 * 4);
    const account = HDKey.fromExtendedKey(device.xpub([H + 7]));
    for (let k = 0; k < result.count; k++) {
      const path = finder.keyPath(result, k);
      const node =
        path[0] === H + 7 ? path.slice(1).reduce((n, i) => n.deriveChild(i), account) : root.deriveChild(path[0]);
      const expected = finder.encodeP2PKH(ripemd160(sha256(node.publicKey as Uint8Array)));
      expect(finder.keyAddress(result, k, "btc-p2pkh")).toEqual(expected);
    }
  });

  it("stops entirely on a failure that is not about one path (wrong PIN, unplugged, not set up)", async () => {
    const wrongPin = {
      getPublicKeys: () => Promise.reject({ message_type: "FAILURE", message: { code: 7, message: "PIN invalid" } }),
    };
    await expect(
      finder.scan({ device: wrongPin, templates: finder.standardTemplates(), range: RANGE })
    ).rejects.toMatchObject({
      message: { code: 7 },
    });
    const unplugged = { getPublicKeys: () => Promise.reject(new Error("Device disconnected")) };
    await expect(
      finder.scan({ device: unplugged, templates: finder.standardTemplates(), range: RANGE })
    ).rejects.toThrow("Device disconnected");
    const silent = { getPublicKeys: async () => [null] };
    await expect(finder.scan({ device: silent, templates: finder.standardTemplates(), range: RANGE })).rejects.toThrow(
      /returned no public key/
    );
  });

  it("refuses a key the device returns for the wrong path", async () => {
    const inner = softwareDevice(ABANDON);
    const confused = {
      // Always answers with the first Bitcoin account, whatever was asked.
      getPublicKeys: () => inner.getPublicKeys([{ addressNList: [H + 44, H + 0, H + 0] }]),
    };
    await expect(
      finder.scan({ device: confused, templates: finder.standardTemplates(), range: RANGE })
    ).rejects.toThrow(/does not belong to/);
  });

  it("can be cancelled", async () => {
    let calls = 0;
    const inner = softwareDevice(ABANDON);
    const device = {
      getPublicKeys: (msgs: Array<{ addressNList: number[] }>) => {
        calls++;
        return inner.getPublicKeys(msgs);
      },
    };
    await expect(
      finder.scan({ device, templates: finder.standardTemplates(), range: RANGE, shouldCancel: () => calls >= 2 })
    ).rejects.toBeInstanceOf(finder.ScanCancelled);
    expect(calls).toEqual(2);
  });

  it("rejects ranges that make no sense or would not fit in memory", async () => {
    const device = softwareDevice(ABANDON);
    const templates = finder.standardTemplates();
    await expect(finder.scan({ device, templates, range: { accounts: 0, addresses: 5 } })).rejects.toThrow(/Accounts/);
    await expect(finder.scan({ device, templates, range: { accounts: 1, addresses: 1.5 } })).rejects.toThrow(
      /Addresses/
    );
    await expect(finder.scan({ device, templates, range: { accounts: 1000, addresses: 100000 } })).rejects.toThrow(
      /more than/
    );
    expect(device.requested).toHaveLength(0);
  });
});

describe("checking the arithmetic against the device", () => {
  const wallet = reference.wallets[0];
  const vectors = wallet.vectors as Record<string, Record<finder.AddressFormat, string>>;
  // A "device" that answers address requests from the independent reference set.
  const referenceDevice = (corrupt?: string): finder.AddressSource => {
    const answer = (path: number[], format: finder.AddressFormat) => {
      const address = vectors[finder.pathToString(path)][format];
      return address === corrupt ? "1BitcoinEaterAddressDontSendf59kuE" : address;
    };
    const scriptTypes: Record<string, finder.AddressFormat> = {
      p2pkh: "btc-p2pkh",
      "p2sh-p2wpkh": "btc-p2sh-p2wpkh",
      p2wpkh: "btc-p2wpkh",
      p2tr: "btc-p2tr",
    };
    return {
      btcGetAddress: async (msg) => answer(msg.addressNList, scriptTypes[msg.scriptType]),
      ethGetAddress: async (msg) => answer(msg.addressNList, "eth").toLowerCase(),
      tronGetAddress: async (msg) => answer(msg.addressNList, "tron"),
    };
  };
  let result: finder.ScanResult;
  beforeAll(async () => {
    result = await finder.scan({ device: softwareDevice(wallet.mnemonic), templates: allTemplates(), range: RANGE });
  });

  it("agrees at the first and last position of every standard pattern", async () => {
    const checks = await finder.crossCheck(referenceDevice(), result);
    expect(checks).toHaveLength(finder.standardTemplates().length * 2);
    expect(checks.map((c) => c.status)).toEqual(checks.map(() => "agree"));
    expect(checks.map((c) => c.path)).toEqual(
      expect.arrayContaining(["m/44'/195'/0'/0/0", "m/44'/195'/2'/0/5", "m/86'/0'/2'/1/5", "m/44'/60'/2'/5"])
    );
  });

  it("flags a disagreement", async () => {
    const checks = await finder.crossCheck(referenceDevice(vectors["m/44'/0'/0'/0/0"]["btc-p2pkh"]), result);
    expect(checks.filter((c) => c.status === "DISAGREE").map((c) => c.path)).toEqual(["m/44'/0'/0'/0/0"]);
  });

  it("says so when the device cannot answer", async () => {
    const noTron = referenceDevice();
    noTron.tronGetAddress = () =>
      Promise.reject({ message_type: "FAILURE", message: { code: 1, message: "Unknown message" } });
    const checks = await finder.crossCheck(noTron, result);
    const tron = checks.filter((c) => c.format === "tron");
    expect(tron.map((c) => c.status)).toEqual(["unavailable", "unavailable"]);
    expect(tron[0].detail).toMatch(/Unknown message/);
    expect(checks.filter((c) => c.format !== "tron").every((c) => c.status === "agree")).toBe(true);
  });
});

describe("the downloadable list", () => {
  it("has one line per key with the columns the header names", async () => {
    const result = await finder.scan({
      device: softwareDevice(ABANDON),
      templates: finder.standardTemplates(),
      range: RANGE,
    });
    const k = indexByPath(result).get("m/44'/195'/0'/0/0") as number;
    expect(finder.csvRowStandard(result, k)).toEqual(
      '"Tron: TronLink, Trust, Ledger, KeepKey and most others"'.replace(/^/, "tron,") +
        ",m/44'/195'/0'/0/0,Tron,TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"
    );
    const all = finder.csvRowAll(result, k);
    expect(all.endsWith("0xC8599111F29c1e1E061265b4AF93eA1F274aD78A,TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH")).toBe(true);
    // Quoted label counts as one column.
    expect(all.replace(/"[^"]*"/, "label").split(",")).toHaveLength(finder.CSV_HEADER_ALL.split(",").length);
  });
});
