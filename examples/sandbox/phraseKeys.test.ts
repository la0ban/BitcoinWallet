import * as finder from "./addressFinder";
// Reference addresses from bip_utils, an independent implementation. Wallet 2 is behind a passphrase.
import * as reference from "./json/addressFinderVectors.json";
import * as phrase from "./phraseKeys";

// The full path list now includes Tron accounts up to 999, so scans in these tests take longer than jest's default.
jest.setTimeout(120000);

const ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
// The recovery phrase the repository's KeepKey emulator tests load (integration/src).
const ALCOHOL = "alcohol woman abuse must during monitor noble actual mixed trade anger aisle";
const NOW = new Date("2026-01-02T03:04:05Z");

async function scanFile(file: phrase.PublicKeysFile, range: finder.ScanRange): Promise<finder.ScanResult> {
  const templates = finder.standardTemplates().concat(finder.unusualTemplates());
  const results = [];
  for (const wallet of file.wallets) {
    results.push(await finder.scan({ device: phrase.fileKeySource(wallet), templates, range, source: wallet.label }));
  }
  return finder.mergeResults(results);
}

describe("checking a typed phrase", () => {
  it("accepts a valid phrase however it is spaced or capitalised", () => {
    expect(phrase.checkPhrase(ABANDON)).toEqual({ ok: true, wordCount: 12 });
    expect(phrase.checkPhrase(`  Abandon ABANDON\n${ABANDON.split(" ").slice(2).join("\t ")} \n`)).toEqual({
      ok: true,
      wordCount: 12,
    });
    expect(phrase.normalizePhrase(" Alcohol   WOMAN\nabuse ")).toEqual("alcohol woman abuse");
  });

  it("points at misspelled words", () => {
    const check = phrase.checkPhrase(ABANDON.replace("about", "abuot").replace("abandon", "abandn"));
    expect(check.ok).toBe(false);
    expect(check.problem).toEqual(
      "Not in the standard word list: word 1 (“abandn”), word 12 (“abuot”). Check the spelling."
    );
  });

  it("explains a wrong number of words, a failed built-in check and an empty box", () => {
    expect(phrase.checkPhrase(ABANDON.split(" ").slice(0, 11).join(" ")).problem).toMatch(/This one has 11/);
    // All real words, but the last one no longer matches the checksum.
    expect(phrase.checkPhrase(ABANDON.replace("about", "abandon")).problem).toMatch(/built-in check does not add up/);
    expect(phrase.checkPhrase("   ").problem).toEqual("Enter the recovery phrase.");
  });
});

describe("the public-keys file", () => {
  it("holds one wallet for a phrase alone and two when there is a password", () => {
    const alone = phrase.buildPublicKeysFile(ABANDON, "", { accounts: 2, addresses: 8, now: NOW });
    expect(alone.wallets.map((w) => w.label)).toEqual(["Recovery phrase"]);
    const both = phrase.buildPublicKeysFile(ABANDON, "correct horse", { accounts: 2, addresses: 8, now: NOW });
    expect(both.wallets.map((w) => w.label)).toEqual(["Without the password", "With the password"]);
    expect(both.wallets[0].keys).toEqual(alone.wallets[0].keys);
    expect(both.wallets[1].keys["m/44'/195'/0'"]).not.toEqual(both.wallets[0].keys["m/44'/195'/0'"]);
    expect(both).toMatchObject({
      format: "address-finder-public-keys",
      version: 1,
      accounts: 2,
      addresses: 8,
      created: "2026-01-02T03:04:05.000Z",
    });
    // Unless told otherwise, the one all-hardened pattern is prepared for its first 200 addresses.
    const usual = phrase.buildPublicKeysFile(ABANDON, "", { accounts: 1, now: NOW });
    expect(usual.addresses).toEqual(200);
    expect(usual.wallets[0].keys["m/0'/1'/199'"]).toMatch(/^xpub/);
    expect(usual.wallets[0].keys["m/0'/1'/200'"]).toBeUndefined();
  });

  it("contains the keys a scan asks for, and only public keys", () => {
    const file = phrase.buildPublicKeysFile(ALCOHOL, "Zebra-Quartz 77", { accounts: 3, addresses: 8, now: NOW });
    const templates = finder.standardTemplates().concat(finder.unusualTemplates());
    const wanted = finder.scanPrefixes(templates, { accounts: 3, addresses: 8 }).map(finder.pathToString);
    for (const wallet of file.wallets) {
      expect(Object.keys(wallet.keys).sort()).toEqual(wanted.slice().sort());
      expect(Object.values(wallet.keys).every((key) => /^xpub[1-9A-HJ-NP-Za-km-z]{107}$/.test(key))).toBe(true);
    }
    expect(wanted).toEqual(
      expect.arrayContaining(["m", "m/44'/195'/2'", "m/86'/0'/0'", "m/0'/1'/7'", "m/44'/60'/160720'/0'"])
    );
    // Nothing secret is in the file: no private key, no password, none of the words. (Booleans keep a failure
    // message from printing the whole file.)
    const text = JSON.stringify(file);
    expect(/"[a-z]prv/i.test(text)).toBe(false);
    expect(text.includes("Zebra-Quartz")).toBe(false);
    expect(
      ALCOHOL.split(" ").some(
        (word) => text.toLowerCase().includes(`"${word}`) || text.toLowerCase().includes(`${word} `)
      )
    ).toBe(false);
    expect(Object.keys(file).sort()).toEqual(["accounts", "addresses", "created", "format", "version", "wallets"]);
    expect(Object.keys(file.wallets[1]).sort()).toEqual(["keys", "label"]);
  });

  it("exports the same public keys the KeepKey emulator does for the same phrase", () => {
    // Expected values are the ones recorded in integration/src/bitcoin/bitcoin.ts.
    const keys = phrase.buildPublicKeysFile(ALCOHOL, "", { accounts: 1, addresses: 8, now: NOW }).wallets[0].keys;
    expect(keys["m/44'/0'/0'"]).toEqual(
      "xpub6D1weXBcFAo8CqBbpP4TbH5sxQH8ZkqC5pDEvJ95rNNBZC9zrKmZP2fXMuve7ZRBe18pWQQsGg68jkq24mZchHwYENd8cCiSb71u3KD4AFH"
    );
    expect(keys["m/49'/0'/0'"]).toEqual(
      "xpub6DExuxjQ16sWy5TF4KkLV65YGqCJ5pyv7Ej7d9yJNAXz7C1M9intqszXfaNZG99KsDJdQ29wUKBTZHZFXUaPbKTZ5Z6f4yowNvAQ8fEJw2G"
    );
  });

  it("refuses a phrase that does not check out, or a senseless account count", () => {
    expect(() => phrase.buildPublicKeysFile(ABANDON.replace("about", "abandon"), "", { accounts: 2 })).toThrow(
      /built-in check/
    );
    expect(() => phrase.buildPublicKeysFile(ABANDON, "", { accounts: 0 })).toThrow(/whole number from 1 to 1000/);
    expect(() => phrase.buildPublicKeysFile(ABANDON, "", { accounts: 2.5 })).toThrow(/whole number/);
  });

  it("survives being saved and loaded", () => {
    const file = phrase.buildPublicKeysFile(ABANDON, "pw", { accounts: 2, addresses: 8, now: NOW });
    expect(phrase.parsePublicKeysFile(JSON.stringify(file))).toEqual(file);
    expect(phrase.parsePublicKeysFile(JSON.stringify(file, null, 2))).toEqual(file);
  });

  it("rejects files that are not what they should be", () => {
    const file = phrase.buildPublicKeysFile(ABANDON, "", { accounts: 1, addresses: 8, now: NOW });
    const notOurs = /not a public-keys file made by the recovery phrase page/;
    expect(() => phrase.parsePublicKeysFile("hello")).toThrow(notOurs);
    expect(() => phrase.parsePublicKeysFile("{}")).toThrow(notOurs);
    expect(() => phrase.parsePublicKeysFile(JSON.stringify({ ...file, format: "something else" }))).toThrow(notOurs);
    expect(() => phrase.parsePublicKeysFile(JSON.stringify({ ...file, wallets: [] }))).toThrow(notOurs);
    expect(() => phrase.parsePublicKeysFile(JSON.stringify({ ...file, version: 2 }))).toThrow(/newer version/);
    const damaged = JSON.parse(JSON.stringify(file));
    damaged.wallets[0].keys["m/44'/0'/0'"] = "xpub-but-not-really";
    expect(() => phrase.parsePublicKeysFile(JSON.stringify(damaged))).toThrow(
      /damaged: the entry for m\/44'\/0'\/0' is not a public key/
    );
  });

  it("refuses anything carrying private keys", () => {
    const file = phrase.buildPublicKeysFile(ABANDON, "", { accounts: 1, addresses: 8, now: NOW });
    const poisoned = JSON.parse(JSON.stringify(file));
    // The extended PRIVATE key of the BIP32 test vector 1 master node.
    poisoned.wallets[0].keys["m/44'/0'/0'"] =
      "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    expect(() => phrase.parsePublicKeysFile(JSON.stringify(poisoned))).toThrow(/PRIVATE keys/);
  });
});

describe("scanning from a public-keys file", () => {
  it.each(reference.wallets.map((w, n) => [n, w.passphrase ? "with a passphrase" : "no passphrase"]))(
    "gives the addresses of the independent reference implementation (wallet %i, %s)",
    async (n) => {
      const wallet = reference.wallets[n as number];
      const vectors = wallet.vectors as Record<string, Record<finder.AddressFormat, string>>;
      const file = phrase.buildPublicKeysFile(wallet.mnemonic, wallet.passphrase, {
        accounts: 3,
        addresses: 8,
        now: NOW,
      });
      const result = await scanFile(file, { accounts: 3, addresses: 6 });
      // The wallet the reference was made for: the only one when there is no passphrase, the second when there is.
      const label = wallet.passphrase ? phrase.LABEL_WITH_PASSWORD : phrase.LABEL_SINGLE;
      const byPath = new Map<string, number>();
      for (let k = 0; k < result.count; k++) {
        if (finder.keySource(result, k) === label) byPath.set(finder.pathToString(finder.keyPath(result, k)), k);
      }
      expect(Object.keys(vectors).length).toBeGreaterThan(20);
      for (const [path, expected] of Object.entries(vectors)) {
        const k = byPath.get(path) as number;
        expect(k).toBeDefined();
        const got = Object.fromEntries(finder.ADDRESS_FORMATS.map((f) => [f, finder.keyAddress(result, k, f)]));
        expect({ path, ...got }).toEqual({ path, ...expected });
      }
      for (const run of result.runs) expect(run.error).toBeUndefined();
    }
  );

  it("treats the words alone and the words with the password as two different wallets", async () => {
    const wallet = reference.wallets[2];
    const expected = (wallet.vectors as Record<string, Record<string, string>>)["m/44'/195'/0'/0/0"].tron;
    const file = phrase.buildPublicKeysFile(wallet.mnemonic, wallet.passphrase, {
      accounts: 1,
      addresses: 8,
      now: NOW,
    });
    const result = await scanFile(file, { accounts: 1, addresses: 1 });
    const firstTron = (label: string) => {
      for (let k = 0; k < result.count; k++) {
        if (
          finder.keySource(result, k) === label &&
          finder.pathToString(finder.keyPath(result, k)) === "m/44'/195'/0'/0/0"
        ) {
          return finder.keyAddress(result, k, "tron");
        }
      }
      return undefined;
    };
    expect(firstTron(phrase.LABEL_WITH_PASSWORD)).toEqual(expected);
    expect(firstTron(phrase.LABEL_WITHOUT_PASSWORD)).toMatch(/^T/);
    expect(firstTron(phrase.LABEL_WITHOUT_PASSWORD)).not.toEqual(expected);
  });

  it("labels every key with its wallet and puts the wallet in downloads", async () => {
    const file = phrase.buildPublicKeysFile(ABANDON, "pw", { accounts: 1, addresses: 8, now: NOW });
    const result = await scanFile(file, { accounts: 1, addresses: 2 });
    const single = await finder.scan({
      device: phrase.fileKeySource(file.wallets[0]),
      templates: finder.standardTemplates().concat(finder.unusualTemplates()),
      range: { accounts: 1, addresses: 2 },
    });
    expect(result.count).toEqual(single.count * 2);
    expect(finder.keySource(result, 0)).toEqual("Without the password");
    expect(finder.keySource(result, result.count - 1)).toEqual("With the password");
    expect(finder.csvHeader(result, false)).toEqual("wallet,coin,derivation,path,address_type,address");
    expect(finder.csvRowStandard(result, 0)).toEqual(
      "Without the password,tron,\"Tron: TronLink, Trust, Ledger, KeepKey and most others\",m/44'/195'/0'/0/0,Tron,TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"
    );
    expect(finder.csvHeader(single, false)).toEqual("coin,derivation,path,address_type,address");
    expect(finder.csvHeader(result, true).startsWith("wallet,derivation,path,")).toBe(true);
    // A found address reports which wallet it is in.
    const matches = await finder.findMatches(
      result,
      finder.parseTargets(finder.keyAddress(result, result.count - 1, "btc-p2pkh"))
    );
    expect(matches.map((m) => finder.keySource(result, m.key))).toEqual(["With the password"]);
  });

  it("reports what the file was not prepared for instead of leaving it out silently", async () => {
    const file = phrase.buildPublicKeysFile(ABANDON, "", { accounts: 2, addresses: 8, now: NOW });
    const result = await scanFile(file, { accounts: 4, addresses: 3 });
    const legacy = result.runs.find((r) => r.template.pattern === "m/44'/0'/a'/c/i") as finder.TemplateRun;
    expect(legacy.error).toEqual("m/44'/0'/2' is not in the public-keys file");
    expect(legacy.scanned).toEqual(2 * 2 * 3);
    expect(legacy.planned).toEqual(4 * 2 * 3);
    // The main Tron path is complete: the file holds Tron accounts up to 999 for the further-accounts check.
    const tron = result.runs.find((r) => r.template.pattern === "m/44'/195'/a'/0/i") as finder.TemplateRun;
    expect(tron.error).toBeUndefined();
    expect(tron.scanned).toEqual(4 * 3);
    // Patterns that do not depend on the account number are complete.
    const root = result.runs.find((r) => r.template.pattern === "m/c/i") as finder.TemplateRun;
    expect(root.error).toBeUndefined();
    expect(root.scanned).toEqual(root.planned);
  });

  it("shows the first address of each standard path so the wallet can be recognised", async () => {
    const file = phrase.buildPublicKeysFile(ABANDON, "", { accounts: 1, addresses: 8, now: NOW });
    const preview = await phrase.previewAddresses(file.wallets[0]);
    expect(preview.map((p) => `${p.path} ${p.address}`)).toEqual([
      "m/44'/195'/0'/0/0 TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH",
      "m/44'/0'/0'/0/0 1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
      "m/49'/0'/0'/0/0 37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf",
      "m/84'/0'/0'/0/0 bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
      "m/86'/0'/0'/0/0 bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
      "m/44'/60'/0'/0/0 0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
      `m/44'/60'/0'/0 ${
        (reference.wallets[0].vectors as Record<string, Record<string, string>>)["m/44'/60'/0'/0"].eth
      }`,
    ]);
  });
});
