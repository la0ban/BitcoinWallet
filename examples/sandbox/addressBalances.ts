/**
 * Balance lookups for scanned addresses.
 *
 * Everything here talks to public blockchain services, so it is kept apart from the modules that handle keys. Only
 * addresses are sent. Three rules keep the answers trustworthy:
 *   - a lookup that fails is reported as failed, never as an empty balance;
 *   - every bulk query carries two control entries whose balances are known to be non-zero, and the whole answer is
 *     discarded if they come back empty;
 *   - every non-zero balance found in bulk is asked for again with a plain single-address query.
 *
 * Services used (all reachable from a browser without an API key):
 *   Tron      tron-rpc.publicnode.com, then api.trongrid.io
 *   Ethereum  ethereum-rpc.publicnode.com, then eth.llamarpc.com
 *   Bitcoin   blockstream.info and mempool.space
 *   Prices    api.coingecko.com (no addresses are sent)
 */
import { encodeTron } from "./addressFinder";

/*
 * ── Assets ─────────────────────────────────────────────────────────────────────────────────────────────────────────
 */

export type Asset = "USDT-TRON" | "TRX" | "BTC" | "ETH" | "USDT-ETH";

export type PriceId = "bitcoin" | "ethereum" | "tron" | "tether";

export const ASSET_INFO: Record<Asset, { name: string; unit: string; decimals: number; price: PriceId }> = {
  "USDT-TRON": { name: "USDT on Tron", unit: "USDT", decimals: 6, price: "tether" },
  TRX: { name: "TRX", unit: "TRX", decimals: 6, price: "tron" },
  BTC: { name: "Bitcoin", unit: "BTC", decimals: 8, price: "bitcoin" },
  ETH: { name: "Ether", unit: "ETH", decimals: 18, price: "ethereum" },
  "USDT-ETH": { name: "USDT on Ethereum", unit: "USDT", decimals: 6, price: "tether" },
};

const ZERO = BigInt(0);

/** Writes an amount held in base units (satoshi, sun, wei) as a decimal number, without rounding. */
export function formatUnits(amount: bigint, decimals: number): string {
  const digits = amount.toString().padStart(decimals + 1, "0");
  const whole = digits.slice(0, digits.length - decimals);
  const fraction = digits.slice(digits.length - decimals).replace(/0+$/, "");
  return fraction ? `${whole}.${fraction}` : whole;
}

/** Approximate numeric value, for sorting and for dollar estimates only. */
export function toNumber(amount: bigint, decimals: number): number {
  return Number(formatUnits(amount, decimals));
}

/*
 * ── HTTP ───────────────────────────────────────────────────────────────────────────────────────────────────────────
 */

export interface HttpResponse {
  status: number;
  text(): Promise<string>;
}

export type Fetch = (
  url: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string }
) => Promise<HttpResponse>;

export interface LookupContext {
  fetch: Fetch;
  shouldCancel?: () => boolean;
  onProgress?: (done: number, total: number) => void;
  /** Waiting between retries; replaceable so tests do not sleep. */
  sleep?: (ms: number) => Promise<void>;
}

export class LookupCancelled extends Error {
  constructor() {
    super("Lookup cancelled");
    this.name = "LookupCancelled";
  }
}

/** A reply that says the service is unhappy. `retryable` marks rate limits and outages, which usually pass. */
class ServiceFailure extends Error {
  constructor(message: string, readonly retryable: boolean) {
    super(message);
    this.name = "ServiceFailure";
  }
}

/** A bulk query that the node could not finish in its time or size allowance; a smaller one may work. */
class BatchTooLarge extends Error {
  constructor() {
    super("The bulk query was too large for the service");
    this.name = "BatchTooLarge";
  }
}

const RETRY_DELAYS_MS = [1500, 4000, 8000];

function checkCancel(ctx: LookupContext): void {
  if (ctx.shouldCancel && ctx.shouldCancel()) throw new LookupCancelled();
}

function pause(ctx: LookupContext, ms: number): Promise<void> {
  return ctx.sleep ? ctx.sleep(ms) : new Promise((resolve) => setTimeout(resolve, ms));
}

function reason(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Fetches JSON, retrying rate limits, outages and dropped connections a few times with growing pauses. */
async function requestJson(
  ctx: LookupContext,
  url: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string }
): Promise<any> {
  const host = url.replace(/^https?:\/\//, "").split("/")[0];
  let last: unknown;
  for (let attempt = 0; attempt <= RETRY_DELAYS_MS.length; attempt++) {
    checkCancel(ctx);
    try {
      const response = await ctx.fetch(url, init);
      const text = await response.text();
      if (response.status === 429 || response.status === 403 || response.status >= 500) {
        throw new ServiceFailure(`${host} is busy or limiting requests (HTTP ${response.status})`, true);
      }
      if (response.status < 200 || response.status >= 300) {
        throw new ServiceFailure(`${host} refused the request (HTTP ${response.status})`, false);
      }
      try {
        return JSON.parse(text);
      } catch (e) {
        throw new ServiceFailure(`${host} sent an answer that could not be read`, true);
      }
    } catch (e) {
      if (e instanceof LookupCancelled) throw e;
      last = e instanceof ServiceFailure ? e : new ServiceFailure(`${host} could not be reached (${reason(e)})`, true);
      if (!(last as ServiceFailure).retryable) break;
      if (attempt < RETRY_DELAYS_MS.length) await pause(ctx, RETRY_DELAYS_MS[attempt]);
    }
  }
  throw last;
}

interface Endpoint {
  url: string;
  /** Pause before each request, for services with tight limits on anonymous use. */
  pauseMs: number;
}

const serviceSets: EndpointSet[] = [];

/** Remembers which of a service's endpoints last worked, and moves to the next one when it stops answering. */
class EndpointSet {
  private current = 0;

  constructor(private readonly endpoints: Endpoint[]) {
    serviceSets.push(this);
  }

  reset(): void {
    this.current = 0;
  }

  async run<T>(ctx: LookupContext, action: (base: string) => Promise<T>): Promise<T> {
    let last: unknown;
    for (let tried = 0; tried < this.endpoints.length; tried++) {
      const index = this.current;
      const endpoint = this.endpoints[index];
      try {
        if (endpoint.pauseMs) await pause(ctx, endpoint.pauseMs);
        return await action(endpoint.url);
      } catch (e) {
        if (!(e instanceof ServiceFailure)) throw e;
        last = e;
        // Several requests can fail at the same moment; only the first of them moves on to the next endpoint.
        if (this.current === index) this.current = (index + 1) % this.endpoints.length;
      }
    }
    throw last;
  }
}

/** Forgets which endpoints were last found working. Tests use it to start from a known state. */
export function resetServices(): void {
  for (const set of serviceSets) set.reset();
}

/** Runs tasks with at most `limit` in flight. The first failure stops the rest and is rethrown. */
async function pooled(tasks: Array<() => Promise<void>>, limit: number): Promise<void> {
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) await tasks[next++]();
  };
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, worker));
}

/*
 * ── Multicall3 encoding ────────────────────────────────────────────────────────────────────────────────────────────
 *
 * Multicall3 is a widely used helper contract that runs many read-only calls in one request. It lives at
 * 0xcA11bde05977b3631167028862bE2a173976CA11 on Ethereum and at TEazPvZwDjDtFeJupyo7QunvnrnUjPH8ED on Tron (both
 * listed in the project's own deployment list, github.com/mds1/multicall3). Addresses below are 40 hex digits.
 */

const SELECTOR = {
  /** aggregate3((address,bool,bytes)[]) */
  aggregate3: "82ad56cb",
  /** balanceOf(address) */
  balanceOf: "70a08231",
  /** getEthBalance(address): the chain's native coin, so TRX on Tron */
  getEthBalance: "4d2301cc",
  /** isBlackListed(address), on the USDT contract */
  isBlackListed: "e47d6060",
};

const word = (hex: string) => hex.padStart(64, "0");

export interface Call {
  /** Contract to call, 40 hex digits. */
  target: string;
  /** Call data, hex. */
  data: string;
}

/** ABI-encodes the argument of aggregate3 (every call is allowed to fail on its own). No selector, no 0x. */
export function encodeAggregate3(calls: Call[]): string {
  const bodies = calls.map((call) => {
    const length = call.data.length / 2;
    return (
      word(call.target) +
      word("1") +
      word("60") +
      word(length.toString(16)) +
      call.data.padEnd(Math.ceil(length / 32) * 64, "0")
    );
  });
  let out = word("20") + word(calls.length.toString(16));
  let offset = calls.length * 32;
  for (const body of bodies) {
    out += word(offset.toString(16));
    offset += body.length / 2;
  }
  return out + bodies.join("");
}

/** Decodes the (bool success, bytes returnData)[] that aggregate3 returns. Throws on anything malformed. */
export function decodeAggregate3(hex: string): Array<{ success: boolean; data: string }> {
  const bytes = hex.length / 2;
  const number = (at: number): number => {
    if (!Number.isInteger(at) || at < 0 || at + 32 > bytes) throw new Error("The bulk answer is cut short");
    const digits = hex.slice(at * 2, at * 2 + 64);
    if (!/^0{52}[0-9a-f]{12}$/i.test(digits)) throw new Error("The bulk answer is malformed");
    return parseInt(digits, 16);
  };
  if (!/^([0-9a-f]{64})+$/i.test(hex)) throw new Error("The bulk answer is malformed");
  const array = number(0);
  const count = number(array);
  const base = array + 32;
  const out: Array<{ success: boolean; data: string }> = [];
  for (let n = 0; n < count; n++) {
    const element = base + number(base + n * 32);
    const success = number(element) === 1;
    const dataAt = element + number(element + 32);
    const length = number(dataAt);
    if (dataAt + 32 + length > bytes) throw new Error("The bulk answer is cut short");
    out.push({ success, data: hex.slice((dataAt + 32) * 2, (dataAt + 32 + length) * 2) });
  }
  return out;
}

/*
 * ── Tron and Ethereum: native coin and USDT, in bulk ───────────────────────────────────────────────────────────────
 */

/** One address to look up. `hash` is the 20-byte account hash as 40 hex digits; `id` is the caller's own reference. */
export interface BulkItem {
  id: number;
  hash: string;
}

export interface BulkBalances {
  /** Native coin (TRX in sun, ETH in wei) by id. Zero balances are included. */
  native: Map<number, bigint>;
  /** USDT in millionths by id. Zero balances are included. */
  token: Map<number, bigint>;
  /** Ids that could not be looked up, with the reason. They are in neither map above. */
  failed: Map<number, string>;
  /** Ids whose non-zero balance could not be asked for a second time. */
  unconfirmed: Set<number>;
}

interface BulkChain {
  name: string;
  multicall: string;
  usdt: string;
  /** An account that always holds the native coin, and one that always holds USDT. */
  nativeControl: string;
  tokenControl: string;
  /** Most addresses per bulk query, and how many bulk queries may run at once. */
  batch: number;
  concurrency: number;
  /** Runs aggregate3 with the given encoded argument; returns the encoded answer. */
  aggregate(ctx: LookupContext, argument: string): Promise<string>;
  native(ctx: LookupContext, hash: string): Promise<bigint>;
  token(ctx: LookupContext, hash: string): Promise<bigint>;
}

const hexToBytes = (hex: string) => {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
};

/** The Base58 (T…) form of a 40-hex-digit Tron account hash. */
export function tronAddress(hash: string): string {
  return encodeTron(hexToBytes(hash));
}

function quantity(hex: unknown, what: string): bigint {
  if (typeof hex !== "string" || !/^(0x)?[0-9a-f]+$/i.test(hex))
    throw new ServiceFailure(`${what} sent no number`, false);
  return BigInt(hex.startsWith("0x") ? hex : `0x${hex}`);
}

const ETH_USDT = "dac17f958d2ee523a2206206994597c13d831ec7";
const ETH_MULTICALL = "ca11bde05977b3631167028862be2a173976ca11";
const ethEndpoints = new EndpointSet([
  { url: "https://ethereum-rpc.publicnode.com", pauseMs: 0 },
  { url: "https://eth.llamarpc.com", pauseMs: 0 },
]);

async function ethRpc(ctx: LookupContext, method: string, params: unknown[]): Promise<string> {
  return ethEndpoints.run(ctx, async (base) => {
    const reply = await requestJson(ctx, base, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (reply && typeof reply.result === "string") return reply.result;
    const message = String((reply && reply.error && reply.error.message) || (reply && reply.error) || "no result");
    if (/gas|size|limit|timeout|too large/i.test(message)) throw new BatchTooLarge();
    throw new ServiceFailure(`The Ethereum service answered with an error (${message.slice(0, 120)})`, false);
  });
}

const ETHEREUM: BulkChain = {
  name: "Ethereum",
  multicall: ETH_MULTICALL,
  usdt: ETH_USDT,
  // The wrapped-ether contract holds millions of ETH; the USDT contract holds USDT sent to it by mistake, for good.
  nativeControl: "c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
  tokenControl: ETH_USDT,
  batch: 400,
  concurrency: 2,
  aggregate: async (ctx, argument) =>
    (
      await ethRpc(ctx, "eth_call", [
        { to: `0x${ETH_MULTICALL}`, data: `0x${SELECTOR.aggregate3}${argument}` },
        "latest",
      ])
    ).replace(/^0x/, ""),
  native: async (ctx, hash) => quantity(await ethRpc(ctx, "eth_getBalance", [`0x${hash}`, "latest"]), "Ethereum"),
  token: async (ctx, hash) =>
    quantity(
      await ethRpc(ctx, "eth_call", [{ to: `0x${ETH_USDT}`, data: `0x${SELECTOR.balanceOf}${word(hash)}` }, "latest"]),
      "Ethereum"
    ),
};

const TRON_USDT = "a614f803b6fd780986a42c78ec9c7f77e6ded13c"; // TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t
const TRON_MULTICALL = "32a4f47a74a6810bd0bf861cabab99656a75de9e"; // TEazPvZwDjDtFeJupyo7QunvnrnUjPH8ED
const tronEndpoints = new EndpointSet([
  { url: "https://tron-rpc.publicnode.com", pauseMs: 0 },
  // Anonymous use of TronGrid is tightly limited, so it is the fallback and is used slowly.
  { url: "https://api.trongrid.io", pauseMs: 700 },
]);

async function tronPost(ctx: LookupContext, path: string, body: Record<string, unknown>): Promise<any> {
  return tronEndpoints.run(ctx, async (base) => {
    const reply = await requestJson(ctx, base + path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...body, visible: true }),
    });
    if (reply && reply.Error)
      throw new ServiceFailure(`The Tron service answered with an error (${String(reply.Error).slice(0, 120)})`, true);
    return reply;
  });
}

async function tronConstantCall(
  ctx: LookupContext,
  contract: string,
  functionSelector: string,
  parameter: string
): Promise<string> {
  const reply = await tronPost(ctx, "/wallet/triggerconstantcontract", {
    owner_address: tronAddress(contract),
    contract_address: tronAddress(contract),
    function_selector: functionSelector,
    parameter,
  });
  const answer = reply && Array.isArray(reply.constant_result) ? reply.constant_result[0] : undefined;
  if (typeof answer === "string" && answer.length > 0) return answer;
  const message = String((reply && reply.result && reply.result.message) || "no result");
  // Nodes give read-only calls a short time allowance; a bulk query that is too big runs out of it.
  if (/OutOfTime|timeout|OutOfEnergy|out of/i.test(message)) throw new BatchTooLarge();
  throw new ServiceFailure(`The Tron service could not run the query (${message.slice(0, 120)})`, false);
}

const TRON: BulkChain = {
  name: "Tron",
  multicall: TRON_MULTICALL,
  usdt: TRON_USDT,
  // The USDT contract's own account holds both TRX and USDT that people sent to it by mistake, for good.
  nativeControl: TRON_USDT,
  tokenControl: TRON_USDT,
  // Tron nodes give read-only calls only a few dozen milliseconds, so the bulk queries have to stay small.
  batch: 25,
  concurrency: 3,
  aggregate: (ctx, argument) => tronConstantCall(ctx, TRON_MULTICALL, "aggregate3((address,bool,bytes)[])", argument),
  native: async (ctx, hash) => {
    const account = await tronPost(ctx, "/wallet/getaccount", { address: tronAddress(hash) });
    return BigInt(account && typeof account.balance === "number" ? account.balance : 0);
  },
  token: async (ctx, hash) =>
    quantity(await tronConstantCall(ctx, TRON_USDT, "balanceOf(address)", word(hash)), "Tron"),
};

interface BatchAnswer {
  native?: bigint;
  token?: bigint;
}

async function runBatch(chain: BulkChain, hashes: string[], ctx: LookupContext): Promise<BatchAnswer[]> {
  const calls: Call[] = [];
  for (const hash of hashes.concat([chain.nativeControl])) {
    calls.push({ target: chain.multicall, data: SELECTOR.getEthBalance + word(hash) });
  }
  for (const hash of hashes.concat([chain.tokenControl])) {
    calls.push({ target: chain.usdt, data: SELECTOR.balanceOf + word(hash) });
  }
  const answers = decodeAggregate3(await chain.aggregate(ctx, encodeAggregate3(calls)));
  if (answers.length !== calls.length)
    throw new Error(`${chain.name}: the bulk answer has the wrong number of entries`);
  const value = (n: number) =>
    answers[n].success && answers[n].data.length === 64 ? BigInt(`0x${answers[n].data}`) : undefined;
  const size = hashes.length;
  // The two controls must come back non-zero, or nothing in this answer can be trusted to be a real zero.
  if (!value(size) || !value(2 * size + 1)) {
    throw new Error(`${chain.name}: the bulk answer failed its built-in check`);
  }
  return hashes.map((_, n) => ({ native: value(n), token: value(size + 1 + n) }));
}

async function lookupBulk(chain: BulkChain, items: BulkItem[], ctx: LookupContext): Promise<BulkBalances> {
  const idsByHash = new Map<string, number[]>();
  for (const item of items) {
    const hash = item.hash.toLowerCase();
    const ids = idsByHash.get(hash);
    if (ids) ids.push(item.id);
    else idsByHash.set(hash, [item.id]);
  }
  const hashes = Array.from(idsByHash.keys());
  const found = new Map<string, { native: bigint; token: bigint }>();
  const failedHashes = new Map<string, string>();
  const unconfirmedHashes = new Set<string>();

  const direct = async (hash: string) => ({
    native: await chain.native(ctx, hash),
    token: await chain.token(ctx, hash),
  });

  // The size of a bulk query adapts: it is halved when the node cannot finish one in time, and creeps back up after
  // a run of successes, because how much a node can do in its allowance changes from moment to moment.
  let batchSize = chain.batch;
  let successes = 0;
  let position = 0;
  let done = 0;

  const process = async (batch: string[]): Promise<void> => {
    checkCancel(ctx);
    let answers: BatchAnswer[] | undefined;
    try {
      answers = await runBatch(chain, batch, ctx);
      if (++successes >= 6 && batchSize < chain.batch) {
        batchSize = Math.min(chain.batch, batchSize + Math.max(1, Math.floor(batchSize / 4)));
        successes = 0;
      }
    } catch (e) {
      if (e instanceof LookupCancelled) throw e;
      if (e instanceof BatchTooLarge && batch.length > 1) {
        const half = Math.ceil(batch.length / 2);
        batchSize = Math.max(1, Math.min(batchSize, Math.floor(batch.length / 2)));
        successes = 0;
        await process(batch.slice(0, half));
        await process(batch.slice(half));
        return;
      }
      if (e instanceof ServiceFailure) {
        // The service itself is not answering; asking one address at a time would fail the same way.
        for (const hash of batch) failedHashes.set(hash, e.message);
        done += batch.length;
        if (ctx.onProgress) ctx.onProgress(done, hashes.length);
        return;
      }
      // The bulk route gave an answer that cannot be trusted: fall back to plain single-address queries below.
    }
    for (let n = 0; n < batch.length; n++) {
      const hash = batch[n];
      const answer = answers ? answers[n] : undefined;
      if (answer && answer.native !== undefined && answer.token !== undefined) {
        found.set(hash, { native: answer.native, token: answer.token });
        continue;
      }
      try {
        found.set(hash, await direct(hash));
      } catch (e) {
        if (e instanceof LookupCancelled) throw e;
        failedHashes.set(hash, reason(e));
      }
    }
    done += batch.length;
    if (ctx.onProgress) ctx.onProgress(done, hashes.length);
  };

  const take = (): string[] => {
    const batch = hashes.slice(position, position + batchSize);
    position += batch.length;
    return batch;
  };
  // The first query runs alone: it settles which endpoint works and how large a query the node accepts, so that the
  // parallel ones after it do not all discover the same problem at once.
  if (hashes.length) await process(take());
  const worker = async () => {
    while (position < hashes.length) await process(take());
  };
  await Promise.all(Array.from({ length: chain.concurrency }, worker));

  // Ask again, one address at a time, for everything that came back non-zero. The single-address answer wins.
  for (const [hash, balance] of Array.from(found.entries())) {
    if (balance.native === ZERO && balance.token === ZERO) continue;
    checkCancel(ctx);
    try {
      found.set(hash, await direct(hash));
    } catch (e) {
      if (e instanceof LookupCancelled) throw e;
      unconfirmedHashes.add(hash);
    }
  }

  const out: BulkBalances = { native: new Map(), token: new Map(), failed: new Map(), unconfirmed: new Set() };
  idsByHash.forEach((ids, hash) => {
    for (const id of ids) {
      const balance = found.get(hash);
      if (balance) {
        out.native.set(id, balance.native);
        out.token.set(id, balance.token);
        if (unconfirmedHashes.has(hash)) out.unconfirmed.add(id);
      } else {
        out.failed.set(id, failedHashes.get(hash) || "No answer");
      }
    }
  });
  return out;
}

/** TRX and USDT (TRC-20) balances of Tron accounts. */
export function lookupTron(items: BulkItem[], ctx: LookupContext): Promise<BulkBalances> {
  return lookupBulk(TRON, items, ctx);
}

/** ETH and USDT (ERC-20) balances of Ethereum accounts. */
export function lookupEthereum(items: BulkItem[], ctx: LookupContext): Promise<BulkBalances> {
  return lookupBulk(ETHEREUM, items, ctx);
}

/*
 * ── Tron: who controls an account ──────────────────────────────────────────────────────────────────────────────────
 *
 * A Tron account's signing rights can be reassigned to other keys. When that has been done, the account's own key,
 * and so its recovery phrase, can no longer move anything, whatever balance it shows. Publishing a phrase for such an
 * account is a well-known trap: the victim sends TRX to "pay the fee" and the real controller takes it.
 */

export interface TronControl {
  /** False when the account has never been activated on chain (nothing has been reassigned, then). */
  activated: boolean;
  /** True when the account's own key alone can change its permissions. */
  ownerIsSelf: boolean;
  /** True when the account's own key alone can send funds. */
  activeIsSelf: boolean;
  /** The addresses that hold the owner permission. */
  owners: string[];
}

function ownWeightSuffices(permission: any, self: string): boolean {
  if (!permission || !Array.isArray(permission.keys)) return true; // no explicit permission: the default applies
  const own = permission.keys.find((key: any) => key && key.address === self);
  return !!own && Number(own.weight) >= Number(permission.threshold || 1);
}

/** Interprets a /wallet/getaccount reply (with visible addresses) for the account `self` (T… form). */
export function readTronControl(account: any, self: string): TronControl {
  if (!account || typeof account !== "object" || Object.keys(account).length === 0) {
    return { activated: false, ownerIsSelf: true, activeIsSelf: true, owners: [self] };
  }
  const owner = account.owner_permission;
  const owners = owner && Array.isArray(owner.keys) ? owner.keys.map((key: any) => String(key && key.address)) : [self];
  const actives: any[] = Array.isArray(account.active_permission) ? account.active_permission : [];
  return {
    activated: true,
    ownerIsSelf: ownWeightSuffices(owner, self),
    activeIsSelf: actives.length === 0 || actives.some((permission) => ownWeightSuffices(permission, self)),
    owners,
  };
}

export async function tronControl(hash: string, ctx: LookupContext): Promise<TronControl> {
  const self = tronAddress(hash);
  return readTronControl(await tronPost(ctx, "/wallet/getaccount", { address: self }), self);
}

/*
 * ── USDT: frozen accounts ──────────────────────────────────────────────────────────────────────────────────────────
 *
 * Tether can freeze ("blacklist") an account. The USDT on a frozen account stays visible, but nobody can send it,
 * whatever key they hold, until Tether lifts the freeze. A balance on a frozen account is therefore not money that
 * its recovery phrase can move.
 */

function readFlag(answer: string, what: string): boolean {
  const digits = answer.replace(/^0x/, "");
  if (/^0{64}$/.test(digits)) return false;
  if (/^0{63}1$/.test(digits)) return true;
  throw new ServiceFailure(`${what} sent an answer that is neither yes nor no`, false);
}

/** Whether Tether has frozen this account's USDT on Tron. */
export async function usdtFrozenOnTron(hash: string, ctx: LookupContext): Promise<boolean> {
  return readFlag(await tronConstantCall(ctx, TRON_USDT, "isBlackListed(address)", word(hash)), "The Tron service");
}

/** Whether Tether has frozen this account's USDT on Ethereum. */
export async function usdtFrozenOnEthereum(hash: string, ctx: LookupContext): Promise<boolean> {
  const answer = await ethRpc(ctx, "eth_call", [
    { to: `0x${ETH_USDT}`, data: `0x${SELECTOR.isBlackListed}${word(hash)}` },
    "latest",
  ]);
  return readFlag(answer, "The Ethereum service");
}

/*
 * ── Bitcoin ────────────────────────────────────────────────────────────────────────────────────────────────────────
 */

/** One receiving or change chain of one account: its addresses in address-number order, with the caller's ids. */
export interface BitcoinChain {
  ids: number[];
  addresses: string[];
}

export interface BitcoinBalances {
  /** Balance in satoshi by id, for every address that was looked up. Zero balances are included. */
  satoshi: Map<number, bigint>;
  /** Ids of addresses that have transactions, whatever their balance now. */
  used: Set<number>;
  failed: Map<number, string>;
  /** Ids whose non-zero balance the second service did not confirm. */
  unconfirmed: Set<number>;
  /** Addresses left alone because they lie beyond the gap after the last used address of their chain. */
  skipped: number;
}

const BITCOIN_ENDPOINTS = ["https://blockstream.info/api", "https://mempool.space/api"];
const BITCOIN_CONCURRENCY = 8;

interface AddressStats {
  satoshi: bigint;
  used: boolean;
}

function readEsplora(reply: any): AddressStats {
  const chain = reply && reply.chain_stats;
  const mempool = (reply && reply.mempool_stats) || {};
  if (!chain || typeof chain.funded_txo_sum !== "number" || typeof chain.spent_txo_sum !== "number") {
    throw new ServiceFailure("The Bitcoin service sent an answer that could not be read", false);
  }
  const satoshi =
    chain.funded_txo_sum - chain.spent_txo_sum + (mempool.funded_txo_sum || 0) - (mempool.spent_txo_sum || 0);
  return { satoshi: BigInt(Math.max(0, satoshi)), used: (chain.tx_count || 0) + (mempool.tx_count || 0) > 0 };
}

/** Asks one service, then the other if the first keeps failing. `turn` spreads the load across the two. */
async function bitcoinAddress(ctx: LookupContext, address: string, turn: number): Promise<AddressStats> {
  const first = BITCOIN_ENDPOINTS[turn % 2];
  const second = BITCOIN_ENDPOINTS[(turn + 1) % 2];
  try {
    return readEsplora(await requestJson(ctx, `${first}/address/${address}`));
  } catch (e) {
    if (e instanceof LookupCancelled) throw e;
    return readEsplora(await requestJson(ctx, `${second}/address/${address}`));
  }
}

/**
 * Looks up Bitcoin addresses chain by chain. With a gap (wallets use 20), a chain is followed until that many
 * addresses in a row have never been used, which is how wallets themselves find their coins; the rest of the chain
 * is counted as skipped. With `gap: null` every address is looked up.
 */
export async function lookupBitcoin(
  chains: BitcoinChain[],
  options: { gap: number | null },
  ctx: LookupContext
): Promise<BitcoinBalances> {
  const out: BitcoinBalances = {
    satoshi: new Map(),
    used: new Set(),
    failed: new Map(),
    unconfirmed: new Set(),
    skipped: 0,
  };
  const state = chains.map((chain) => ({
    next: 0,
    horizon: options.gap === null ? chain.addresses.length : Math.min(options.gap, chain.addresses.length),
    lastUsed: -1,
  }));
  let done = 0;
  let scheduled = 0;
  let turn = 0;
  for (;;) {
    const tasks: Array<() => Promise<void>> = [];
    chains.forEach((chain, c) => {
      const s = state[c];
      while (s.next < s.horizon) {
        const n = s.next++;
        const myTurn = turn++;
        tasks.push(async () => {
          checkCancel(ctx);
          try {
            const stats = await bitcoinAddress(ctx, chain.addresses[n], myTurn);
            out.satoshi.set(chain.ids[n], stats.satoshi);
            if (stats.used) {
              out.used.add(chain.ids[n]);
              s.lastUsed = Math.max(s.lastUsed, n);
            }
            if (stats.satoshi > ZERO) {
              // Confirm with the other service; they index the same chain independently.
              try {
                const again = await bitcoinAddress(ctx, chain.addresses[n], myTurn + 1);
                if (again.satoshi !== stats.satoshi) out.unconfirmed.add(chain.ids[n]);
              } catch (e) {
                if (e instanceof LookupCancelled) throw e;
                out.unconfirmed.add(chain.ids[n]);
              }
            }
          } catch (e) {
            if (e instanceof LookupCancelled) throw e;
            out.failed.set(chain.ids[n], reason(e));
          }
          done++;
          if (ctx.onProgress) ctx.onProgress(done, scheduled);
        });
      }
    });
    if (!tasks.length) break;
    scheduled += tasks.length;
    await pooled(tasks, BITCOIN_CONCURRENCY);
    if (options.gap !== null) {
      const gap = options.gap;
      chains.forEach((chain, c) => {
        const s = state[c];
        if (s.lastUsed >= 0) s.horizon = Math.min(chain.addresses.length, Math.max(s.horizon, s.lastUsed + 1 + gap));
      });
    }
  }
  chains.forEach((chain, c) => {
    out.skipped += chain.addresses.length - state[c].next;
  });
  return out;
}

/*
 * ── Prices ─────────────────────────────────────────────────────────────────────────────────────────────────────────
 */

export type Prices = Record<PriceId, number>;

/** Current US-dollar prices. No addresses are sent. */
export async function fetchPrices(ctx: LookupContext): Promise<Prices> {
  const reply = await requestJson(
    ctx,
    "https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,ethereum,tron,tether&vs_currencies=usd"
  );
  const price = (id: PriceId) => {
    const usd = reply && reply[id] && reply[id].usd;
    if (typeof usd !== "number" || !(usd > 0)) throw new ServiceFailure("The price service sent no price", false);
    return usd;
  };
  return { bitcoin: price("bitcoin"), ethereum: price("ethereum"), tron: price("tron"), tether: price("tether") };
}
