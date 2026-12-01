// web3's ABI coder is an independent implementation of the encoding the balance lookups build by hand.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const abi = require("web3-eth-abi");

import * as balances from "./addressBalances";

const CALLS_TYPE = { "Call3[]": { target: "address", allowFailure: "bool", callData: "bytes" } };
const RESULTS_TYPE = { "Result[]": { success: "bool", returnData: "bytes" } };
const word = (hex: string) => hex.padStart(64, "0");
const uint = (n: bigint | number) => word(BigInt(n).toString(16));

const ETH_MULTICALL = "ca11bde05977b3631167028862be2a173976ca11";
const ETH_USDT = "dac17f958d2ee523a2206206994597c13d831ec7";
const WETH = "c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
const TRON_MULTICALL = "32a4f47a74a6810bd0bf861cabab99656a75de9e";
const TRON_USDT = "a614f803b6fd780986a42c78ec9c7f77e6ded13c";

const account = (n: number) => n.toString(16).padStart(40, "0");

interface Ledger {
  native: Record<string, bigint>;
  token: Record<string, bigint>;
}

/** What the fake services should do wrong, if anything. */
interface Faults {
  /** Hosts that always answer HTTP 503. */
  down?: string[];
  /** Number of HTTP 429 answers each host gives before it starts working. */
  busy?: number;
  /** Bulk queries with more than this many calls run out of time, as on a real Tron node. */
  maxCalls?: number;
  /** The bulk route answers zero for everything, controls included. */
  bulkAllZero?: boolean;
  /** The bulk route reports this balance for every account, whatever the ledger says. */
  bulkLies?: bigint;
  /** Hashes whose single-address queries fail. */
  directFails?: string[];
}

/** Fake Tron node, Ethereum node, Bitcoin explorers and price service behind one fetch function. */
function fakeServices(
  ledgers: {
    eth?: Ledger;
    tron?: Ledger;
    btc?: Record<string, [number, number, number]>;
    /** Account hashes Tether has frozen; "garbled" hashes get an answer that is neither yes nor no. */
    frozen?: string[];
    garbled?: string[];
  },
  faults: Faults = {}
) {
  const requests: Array<{ host: string; path: string; body?: any }> = [];
  const sleeps: number[] = [];
  const busyLeft: Record<string, number> = {};
  const reply = (status: number, body: unknown) => ({
    status,
    text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
  });

  const runBulk = (ledger: Ledger, multicall: string, usdt: string, argument: string) => {
    const calls: Array<{ target: string; callData: string }> = abi.decodeParameter(CALLS_TYPE, `0x${argument}`);
    if (faults.maxCalls !== undefined && calls.length > faults.maxCalls) return undefined;
    const results = calls.map((call) => {
      const target = call.target.slice(2).toLowerCase();
      const selector = call.callData.slice(2, 10);
      const who = call.callData.slice(-40).toLowerCase();
      let value: bigint | undefined;
      if (target === multicall && selector === "4d2301cc") value = ledger.native[who] || BigInt(0);
      if (target === usdt && selector === "70a08231") value = ledger.token[who] || BigInt(0);
      if (faults.bulkAllZero && value !== undefined) value = BigInt(0);
      if (faults.bulkLies !== undefined && value !== undefined) value = faults.bulkLies;
      return value === undefined
        ? { success: false, returnData: "0x" }
        : { success: true, returnData: `0x${uint(value)}` };
    });
    return (abi.encodeParameter(RESULTS_TYPE, results) as string).slice(2);
  };

  const frozenAnswer = (hash: string) => {
    if ((ledgers.garbled || []).includes(hash)) return uint(7);
    return uint((ledgers.frozen || []).includes(hash) ? 1 : 0);
  };

  const fetch: balances.Fetch = async (url, init) => {
    const [, host, path] = /^https:\/\/([^/]+)(.*)$/.exec(url) as RegExpExecArray;
    const body = init && init.body ? JSON.parse(init.body) : undefined;
    requests.push({ host, path, body });
    if ((faults.down || []).includes(host)) return reply(503, "down");
    if (faults.busy) {
      busyLeft[host] = busyLeft[host] === undefined ? faults.busy : busyLeft[host];
      if (busyLeft[host] > 0) {
        busyLeft[host]--;
        return reply(429, { Error: "request rate exceeded" });
      }
    }
    const failsDirectly = (hash: string) => (faults.directFails || []).includes(hash);

    if (host === "ethereum-rpc.publicnode.com" || host === "eth.llamarpc.com") {
      const ledger = ledgers.eth as Ledger;
      const ok = (result: string) => reply(200, { jsonrpc: "2.0", id: 1, result });
      if (body.method === "eth_getBalance") {
        const who = body.params[0].slice(2).toLowerCase();
        if (failsDirectly(who)) return reply(200, { jsonrpc: "2.0", id: 1, error: { message: "internal error" } });
        return ok(`0x${(ledger.native[who] || BigInt(0)).toString(16)}`);
      }
      const to = body.params[0].to.slice(2).toLowerCase();
      const data: string = body.params[0].data.slice(2);
      if (to === ETH_USDT && data.startsWith("e47d6060")) return ok(`0x${frozenAnswer(data.slice(-40))}`);
      if (to === ETH_USDT) return ok(`0x${uint(ledger.token[data.slice(-40)] || BigInt(0))}`);
      const answer = runBulk(ledger, ETH_MULTICALL, ETH_USDT, data.slice(8));
      return answer === undefined
        ? reply(200, { jsonrpc: "2.0", id: 1, error: { message: "out of gas" } })
        : ok(`0x${answer}`);
    }

    if (host === "tron-rpc.publicnode.com" || host === "api.trongrid.io") {
      const ledger = ledgers.tron as Ledger;
      const hashOf = (address: string) => {
        const match = Object.keys({ ...ledger.native, ...ledger.token, [TRON_USDT]: 1, [TRON_MULTICALL]: 1 })
          .concat(Array.from({ length: 450 }, (_, n) => account(n)))
          .find((hash) => balances.tronAddress(hash) === address);
        if (!match) throw new Error(`unknown Tron address ${address}`);
        return match;
      };
      if (!body.visible) return reply(200, { Error: "addresses must be sent in visible form" });
      if (path === "/wallet/getaccount") {
        const who = hashOf(body.address);
        if (failsDirectly(who)) return reply(200, { Error: "node error" });
        const sun = ledger.native[who];
        return reply(200, sun === undefined ? {} : { address: body.address, balance: Number(sun) });
      }
      if (path === "/wallet/triggerconstantcontract") {
        const contract = hashOf(body.contract_address);
        if (body.function_selector === "isBlackListed(address)" && contract === TRON_USDT) {
          return reply(200, { result: { result: true }, constant_result: [frozenAnswer(body.parameter.slice(-40))] });
        }
        if (body.function_selector === "balanceOf(address)" && contract === TRON_USDT) {
          return reply(200, {
            result: { result: true },
            constant_result: [uint(ledger.token[body.parameter.slice(-40)] || BigInt(0))],
          });
        }
        if (body.function_selector === "aggregate3((address,bool,bytes)[])" && contract === TRON_MULTICALL) {
          const answer = runBulk(ledger, TRON_MULTICALL, TRON_USDT, body.parameter);
          return answer === undefined
            ? reply(200, {
                result: {
                  code: "OTHER_ERROR",
                  message:
                    "class org.tron.core.vm.program.Program$OutOfTimeException : CPU timeout for 'SWAP1' operation executing",
                },
              })
            : reply(200, { result: { result: true }, constant_result: [answer] });
        }
      }
      return reply(404, "not found");
    }

    if (host === "blockstream.info" || host === "mempool.space") {
      const address = path.replace("/api/address/", "");
      const [funded, spent, txs] = (ledgers.btc || {})[address] || [0, 0, 0];
      return reply(200, {
        address,
        chain_stats: { funded_txo_sum: funded, spent_txo_sum: spent, tx_count: txs },
        mempool_stats: { funded_txo_sum: 0, spent_txo_sum: 0, tx_count: 0 },
      });
    }

    if (host === "api.coingecko.com") {
      return reply(200, {
        bitcoin: { usd: 61016 },
        ethereum: { usd: 1704.67 },
        tron: { usd: 0.29 },
        tether: { usd: 0.999 },
      });
    }
    return reply(404, "not found");
  };

  const ctx: balances.LookupContext = { fetch, sleep: async (ms) => void sleeps.push(ms) };
  return { ctx, requests, sleeps, hosts: () => Array.from(new Set(requests.map((r) => r.host))) };
}

const ETH_LEDGER = (): Ledger => ({
  native: {
    [WETH]: BigInt("2323207938997113338939764"),
    [account(3)]: BigInt("5801590281237777884"),
    [account(7)]: BigInt(1),
  },
  token: { [ETH_USDT]: BigInt("1456228711092"), [account(7)]: BigInt("13999999999160432") },
});
const TRON_LEDGER = (): Ledger => ({
  native: { [TRON_USDT]: BigInt("1098191229843"), [account(4)]: BigInt(10500002), [account(9)]: BigInt(0) },
  token: { [TRON_USDT]: BigInt("11363780969159"), [account(9)]: BigInt("83901158488"), [account(120)]: BigInt(5) },
});
const items = (count: number) => Array.from({ length: count }, (_, id) => ({ id, hash: account(id) }));

beforeEach(() => balances.resetServices());

describe("the contracts that are queried", () => {
  it("are the published Tron USDT and Multicall3 contracts", () => {
    // tether.to lists TR7NHq… as USDT on Tron; github.com/mds1/multicall3 lists TEazPv… as its Tron deployment.
    expect(balances.tronAddress(TRON_USDT)).toEqual("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t");
    expect(balances.tronAddress(TRON_MULTICALL)).toEqual("TEazPvZwDjDtFeJupyo7QunvnrnUjPH8ED");
  });
});

describe("bulk query encoding", () => {
  const calls = [
    { target: ETH_MULTICALL, data: "4d2301cc" + word(account(1)) },
    { target: ETH_USDT, data: "70a08231" + word(account(2)) },
    { target: account(5), data: "abcdef12" },
    { target: account(6), data: "70a08231" + word(account(2)) + word("ff") },
  ];

  it("matches an independent ABI encoder", () => {
    const expected = abi.encodeParameter(
      CALLS_TYPE,
      calls.map((c) => ({ target: `0x${c.target}`, allowFailure: true, callData: `0x${c.data}` }))
    );
    expect(balances.encodeAggregate3(calls)).toEqual(expected.slice(2));
  });

  it("decodes what an independent ABI encoder produces", () => {
    const results = [
      { success: true, returnData: `0x${uint(12345)}` },
      { success: false, returnData: "0x" },
      { success: true, returnData: "0x" + "ab".repeat(40) },
      { success: true, returnData: `0x${uint(BigInt("76771075826289259351577"))}` },
    ];
    const encoded = (abi.encodeParameter(RESULTS_TYPE, results) as string).slice(2);
    expect(balances.decodeAggregate3(encoded)).toEqual(
      results.map((r) => ({ success: r.success, data: r.returnData.slice(2) }))
    );
  });

  it("refuses answers that are cut short or malformed, instead of reading them as zero", () => {
    const encoded = (
      abi.encodeParameter(RESULTS_TYPE, [{ success: true, returnData: `0x${uint(7)}` }]) as string
    ).slice(2);
    expect(() => balances.decodeAggregate3(encoded.slice(0, -64))).toThrow(/cut short/);
    expect(() => balances.decodeAggregate3("zz" + encoded.slice(2))).toThrow(/malformed/);
    expect(() => balances.decodeAggregate3("")).toThrow(/malformed/);
    expect(() => balances.decodeAggregate3("f".repeat(64) + encoded.slice(64))).toThrow(/malformed/);
  });
});

describe("Ethereum and Tron balances", () => {
  it("reports native coin and USDT for every account, in base units", async () => {
    const services = fakeServices({ eth: ETH_LEDGER() });
    const found = await balances.lookupEthereum(items(10), services.ctx);
    expect(found.failed.size).toBe(0);
    expect(found.native.size).toBe(10);
    expect(found.native.get(3)).toEqual(BigInt("5801590281237777884"));
    expect(found.token.get(3)).toEqual(BigInt(0));
    expect(found.native.get(7)).toEqual(BigInt(1));
    expect(found.token.get(7)).toEqual(BigInt("13999999999160432"));
    expect(found.native.get(0)).toEqual(BigInt(0));
    expect(found.unconfirmed.size).toBe(0);
    expect(services.hosts()).toEqual(["ethereum-rpc.publicnode.com"]);
  });

  it("asks again, one address at a time, for every non-zero balance", async () => {
    const services = fakeServices({ tron: TRON_LEDGER() });
    await balances.lookupTron(items(10), services.ctx);
    const single = services.requests.filter((r) => r.path === "/wallet/getaccount").map((r) => r.body.address);
    expect(single.sort()).toEqual([balances.tronAddress(account(4)), balances.tronAddress(account(9))].sort());
  });

  it("splits a long list into bulk queries and covers all of it", async () => {
    const services = fakeServices({ tron: TRON_LEDGER() });
    const progress: Array<[number, number]> = [];
    const found = await balances.lookupTron(items(130), {
      ...services.ctx,
      onProgress: (done, total) => progress.push([done, total]),
    });
    expect(found.native.size).toBe(130);
    expect(found.token.get(120)).toEqual(BigInt(5));
    expect(found.token.get(9)).toEqual(BigInt("83901158488"));
    const bulk = services.requests.filter(
      (r) => r.body && r.body.function_selector === "aggregate3((address,bool,bytes)[])"
    );
    expect(bulk).toHaveLength(Math.ceil(130 / 25));
    expect(progress[progress.length - 1]).toEqual([130, 130]);
  });

  it("gives two ids the same answer when they are the same account", async () => {
    const services = fakeServices({ tron: TRON_LEDGER() });
    const found = await balances.lookupTron(
      [
        { id: 1, hash: account(9) },
        { id: 2, hash: account(9).toUpperCase() },
      ],
      services.ctx
    );
    expect(found.token.get(1)).toEqual(found.token.get(2));
    expect(found.token.get(1)).toEqual(BigInt("83901158488"));
  });

  it("uses smaller bulk queries when the node runs out of time", async () => {
    const services = fakeServices({ tron: TRON_LEDGER() }, { maxCalls: 14 });
    const found = await balances.lookupTron(items(60), services.ctx);
    expect(found.failed.size).toBe(0);
    expect(found.native.size).toBe(60);
    expect(found.token.get(9)).toEqual(BigInt("83901158488"));
  });

  it("goes back to larger bulk queries once the node copes again", async () => {
    const faults: Faults = { maxCalls: 14 };
    const services = fakeServices({ tron: TRON_LEDGER() }, faults);
    const sizes: number[] = [];
    const ctx: balances.LookupContext = {
      ...services.ctx,
      fetch: async (url, init) => {
        const body = init && init.body ? JSON.parse(init.body) : {};
        if (body.function_selector === "aggregate3((address,bool,bytes)[])") {
          const calls = abi.decodeParameter(CALLS_TYPE, `0x${body.parameter}`).length;
          sizes.push(calls / 2 - 1);
          // The node recovers after a while.
          if (sizes.length === 12) faults.maxCalls = undefined;
        }
        return services.ctx.fetch(url, init);
      },
    };
    const found = await balances.lookupTron(items(400), ctx);
    expect(found.failed.size).toBe(0);
    expect(found.native.size).toBe(400);
    expect(Math.min(...sizes)).toBeLessThanOrEqual(6);
    expect(sizes[sizes.length - 1]).toBeGreaterThan(Math.min(...sizes));
    expect(Math.max(...sizes.slice(12))).toBeGreaterThan(6);
  });

  it("does not trust a bulk answer whose control balances come back empty", async () => {
    const services = fakeServices({ tron: TRON_LEDGER() }, { bulkAllZero: true });
    const found = await balances.lookupTron(items(12), services.ctx);
    // The bulk route said "nothing anywhere"; the plain queries it fell back to found the money.
    expect(found.token.get(9)).toEqual(BigInt("83901158488"));
    expect(found.native.get(4)).toEqual(BigInt(10500002));
    expect(found.failed.size).toBe(0);
  });

  it("prefers the single-address answer when the bulk answer disagrees", async () => {
    const services = fakeServices({ eth: ETH_LEDGER() }, { bulkLies: BigInt(42) });
    const found = await balances.lookupEthereum(items(8), services.ctx);
    expect(found.native.get(3)).toEqual(BigInt("5801590281237777884"));
    expect(found.native.get(0)).toEqual(BigInt(0));
    expect(found.token.get(7)).toEqual(BigInt("13999999999160432"));
  });

  it("marks a non-zero balance it could not ask for twice", async () => {
    const services = fakeServices({ tron: TRON_LEDGER() }, { directFails: [account(4)] });
    const found = await balances.lookupTron(items(10), services.ctx);
    expect(found.native.get(4)).toEqual(BigInt(10500002));
    expect(Array.from(found.unconfirmed)).toEqual([4]);
  });

  it("moves to the second service when the first is down", async () => {
    const services = fakeServices({ tron: TRON_LEDGER() }, { down: ["tron-rpc.publicnode.com"] });
    const found = await balances.lookupTron(items(30), services.ctx);
    expect(found.failed.size).toBe(0);
    expect(found.token.get(9)).toEqual(BigInt("83901158488"));
    expect(services.hosts()).toEqual(["tron-rpc.publicnode.com", "api.trongrid.io"]);
    // The first service is tried once, with retries, and then left alone.
    expect(services.requests.filter((r) => r.host === "tron-rpc.publicnode.com")).toHaveLength(4);
  });

  it("waits and retries when a service says it is busy", async () => {
    const services = fakeServices({ eth: ETH_LEDGER() }, { busy: 2 });
    const found = await balances.lookupEthereum(items(5), services.ctx);
    expect(found.failed.size).toBe(0);
    expect(services.sleeps.slice(0, 2)).toEqual([1500, 4000]);
  });

  it("reports failure, not zero, when no service answers", async () => {
    const services = fakeServices({ eth: ETH_LEDGER() }, { down: ["ethereum-rpc.publicnode.com", "eth.llamarpc.com"] });
    const found = await balances.lookupEthereum(items(5), services.ctx);
    expect(found.native.size).toBe(0);
    expect(found.token.size).toBe(0);
    expect(found.failed.size).toBe(5);
    expect(found.failed.get(3)).toMatch(/busy or limiting requests \(HTTP 503\)/);
  });

  it("can be cancelled", async () => {
    const services = fakeServices({ tron: TRON_LEDGER() });
    let calls = 0;
    const ctx = { ...services.ctx, shouldCancel: () => ++calls > 3 };
    await expect(balances.lookupTron(items(200), ctx)).rejects.toBeInstanceOf(balances.LookupCancelled);
  });

  it("sends each chain's addresses only to that chain's services", async () => {
    const services = fakeServices({ eth: ETH_LEDGER(), tron: TRON_LEDGER() });
    await balances.lookupEthereum(items(3), services.ctx);
    await balances.lookupTron(items(3), services.ctx);
    expect(services.hosts().sort()).toEqual(["ethereum-rpc.publicnode.com", "tron-rpc.publicnode.com"]);
  });
});

describe("USDT frozen by Tether", () => {
  it("tells a frozen account from an ordinary one, on Tron and on Ethereum", async () => {
    const services = fakeServices({ eth: ETH_LEDGER(), tron: TRON_LEDGER(), frozen: [account(9), account(7)] });
    expect(await balances.usdtFrozenOnTron(account(9), services.ctx)).toBe(true);
    expect(await balances.usdtFrozenOnTron(account(4), services.ctx)).toBe(false);
    expect(await balances.usdtFrozenOnEthereum(account(7), services.ctx)).toBe(true);
    expect(await balances.usdtFrozenOnEthereum(account(3), services.ctx)).toBe(false);
    // The question goes to the USDT contract of each chain, by the name of its public freeze list.
    const tron = services.requests.find((r) => r.host === "tron-rpc.publicnode.com");
    expect(tron && tron.body).toMatchObject({
      contract_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
      function_selector: "isBlackListed(address)",
    });
    const eth = services.requests.find((r) => r.host === "ethereum-rpc.publicnode.com");
    expect(eth && eth.body.params[0]).toEqual({ to: `0x${ETH_USDT}`, data: `0xe47d6060${word(account(7))}` });
  });

  it("fails rather than guessing when the answer is neither yes nor no", async () => {
    const services = fakeServices({ eth: ETH_LEDGER(), tron: TRON_LEDGER(), garbled: [account(5)] });
    await expect(balances.usdtFrozenOnTron(account(5), services.ctx)).rejects.toThrow(/neither yes nor no/);
    await expect(balances.usdtFrozenOnEthereum(account(5), services.ctx)).rejects.toThrow(/neither yes nor no/);
  });
});

describe("who controls a Tron account", () => {
  const self = "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH";
  const other = "TUmdykWXNWHbRk3V4wFGKGHKMdh6jHzijm";

  it("sees that the signing rights were handed to another key (shape taken from a real account)", () => {
    const control = balances.readTronControl(
      {
        address: self,
        owner_permission: { permission_name: "lol", threshold: 1, keys: [{ address: other, weight: 1 }] },
        active_permission: [{ keys: [{ address: other, weight: 1 }], threshold: 1 }],
      },
      self
    );
    expect(control).toEqual({ activated: true, ownerIsSelf: false, activeIsSelf: false, owners: [other] });
  });

  it("accepts an ordinary account, a never-used account and an old account without explicit permissions", () => {
    const ordinary = {
      balance: 10500002,
      owner_permission: { permission_name: "owner", threshold: 1, keys: [{ address: self, weight: 1 }] },
      active_permission: [{ keys: [{ address: self, weight: 1 }], threshold: 1 }],
    };
    expect(balances.readTronControl(ordinary, self)).toEqual({
      activated: true,
      ownerIsSelf: true,
      activeIsSelf: true,
      owners: [self],
    });
    expect(balances.readTronControl({}, self)).toEqual({
      activated: false,
      ownerIsSelf: true,
      activeIsSelf: true,
      owners: [self],
    });
    expect(balances.readTronControl({ balance: 5 }, self)).toMatchObject({
      activated: true,
      ownerIsSelf: true,
      activeIsSelf: true,
    });
  });

  it("sees a shared account where the own key is not enough on its own", () => {
    const shared = {
      owner_permission: {
        threshold: 2,
        keys: [
          { address: self, weight: 1 },
          { address: other, weight: 1 },
        ],
      },
      active_permission: [
        {
          threshold: 2,
          keys: [
            { address: self, weight: 1 },
            { address: other, weight: 1 },
          ],
        },
      ],
    };
    expect(balances.readTronControl(shared, self)).toMatchObject({
      ownerIsSelf: false,
      activeIsSelf: false,
      owners: [self, other],
    });
  });

  it("reads it from the service", async () => {
    const services = fakeServices({ tron: TRON_LEDGER() });
    expect(await balances.tronControl(account(4), services.ctx)).toMatchObject({ activated: true, ownerIsSelf: true });
    expect(await balances.tronControl(account(1), services.ctx)).toMatchObject({ activated: false });
  });
});

describe("Bitcoin balances", () => {
  const chain = (name: string, length: number, firstId: number): balances.BitcoinChain => ({
    ids: Array.from({ length }, (_, n) => firstId + n),
    addresses: Array.from({ length }, (_, n) => `${name}${n}`),
  });

  it("follows a chain until 20 unused addresses in a row, like a wallet does", async () => {
    // Used at 0, 5 and 24 (within 20 of the previous one), and at 60 (beyond the gap after 24).
    const ledger: Record<string, [number, number, number]> = {
      r0: [5000, 5000, 2],
      r5: [70000, 0, 1],
      r24: [1200, 0, 1],
      r60: [999, 0, 1],
    };
    const services = fakeServices({ btc: ledger });
    const found = await balances.lookupBitcoin([chain("r", 100, 0), chain("c", 100, 1000)], { gap: 20 }, services.ctx);
    expect(found.satoshi.get(5)).toEqual(BigInt(70000));
    expect(found.satoshi.get(24)).toEqual(BigInt(1200));
    expect(found.satoshi.get(0)).toEqual(BigInt(0));
    expect(Array.from(found.used).sort((a, b) => a - b)).toEqual([0, 5, 24]);
    // Receiving chain was followed to 24 + 20; the change chain stopped after its first 20.
    expect(found.satoshi.has(44)).toBe(true);
    expect(found.satoshi.has(45)).toBe(false);
    expect(found.satoshi.has(60)).toBe(false);
    expect(found.satoshi.has(1019)).toBe(true);
    expect(found.satoshi.has(1020)).toBe(false);
    expect(found.skipped).toEqual(100 - 45 + (100 - 20));
    expect(found.failed.size).toBe(0);
  });

  it("looks at every address when told not to stop at gaps", async () => {
    const services = fakeServices({ btc: { r60: [999, 0, 1] } });
    const found = await balances.lookupBitcoin([chain("r", 100, 0)], { gap: null }, services.ctx);
    expect(found.satoshi.size).toBe(100);
    expect(found.satoshi.get(60)).toEqual(BigInt(999));
    expect(found.skipped).toBe(0);
  });

  it("spreads requests over two services and confirms non-zero balances with the other one", async () => {
    const services = fakeServices({ btc: { r3: [70000, 0, 1] } });
    await balances.lookupBitcoin([chain("r", 20, 0)], { gap: 20 }, services.ctx);
    expect(services.hosts().sort()).toEqual(["blockstream.info", "mempool.space"]);
    const asked = services.requests.filter((r) => r.path.endsWith("/r3")).map((r) => r.host);
    expect(asked.sort()).toEqual(["blockstream.info", "mempool.space"]);
  });

  it("keeps going on one service when the other is down, and reports failure only when both are", async () => {
    const one = fakeServices({ btc: { r3: [70000, 0, 1] } }, { down: ["blockstream.info"] });
    const found = await balances.lookupBitcoin([chain("r", 20, 0)], { gap: 20 }, one.ctx);
    expect(found.failed.size).toBe(0);
    expect(found.satoshi.get(3)).toEqual(BigInt(70000));

    const none = fakeServices({ btc: { r3: [70000, 0, 1] } }, { down: ["blockstream.info", "mempool.space"] });
    const nothing = await balances.lookupBitcoin([chain("r", 20, 0)], { gap: 20 }, none.ctx);
    expect(nothing.satoshi.size).toBe(0);
    expect(nothing.failed.size).toBe(20);
  });
});

describe("prices and amounts", () => {
  it("reads dollar prices and sends no addresses", async () => {
    const services = fakeServices({});
    expect(await balances.fetchPrices(services.ctx)).toEqual({
      bitcoin: 61016,
      ethereum: 1704.67,
      tron: 0.29,
      tether: 0.999,
    });
    expect(services.requests).toHaveLength(1);
    expect(services.requests[0].path).toEqual(
      "/api/v3/simple/price?ids=bitcoin,ethereum,tron,tether&vs_currencies=usd"
    );
  });

  it("writes base units as exact decimal amounts", () => {
    expect(balances.formatUnits(BigInt("83901158488"), 6)).toEqual("83901.158488");
    expect(balances.formatUnits(BigInt(1), 8)).toEqual("0.00000001");
    expect(balances.formatUnits(BigInt("5801590281237777884"), 18)).toEqual("5.801590281237777884");
    expect(balances.formatUnits(BigInt(250000000), 8)).toEqual("2.5");
    expect(balances.formatUnits(BigInt(0), 6)).toEqual("0");
    expect(balances.toNumber(BigInt("83901158488"), 6)).toBeCloseTo(83901.158488, 6);
  });
});
