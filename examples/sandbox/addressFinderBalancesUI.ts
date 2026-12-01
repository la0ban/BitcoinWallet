/**
 * The Balances card of the Address Finder: looks up what the scanned addresses hold and lists them, highest value
 * first.
 *
 * This is the only part of the finder that uses the network. It sends addresses, and nothing else, to the public
 * services named in addressBalances.ts, and only after the person clicks the button.
 */
import $ from "jquery";

import * as balances from "./addressBalances";
import * as finder from "./addressFinder";

export interface BalancesPanel {
  /** Makes the card ready for a new scan result. */
  show(scan: finder.ScanResult, severalWallets: boolean): void;
  /** Stops any lookup in progress and empties the card. */
  clear(): void;
}

type Scope = "standard" | "everything" | "exhaustive";

/** How many unused addresses in a row end the search along a Bitcoin chain, as wallets do it. */
const BITCOIN_GAP = 20;

interface Plan {
  tron: balances.BulkItem[];
  ethereum: balances.BulkItem[];
  bitcoin: balances.BitcoinChain[];
  bitcoinAddresses: number;
}

interface Row {
  key: number;
  asset: balances.Asset;
  amount: bigint;
  address: string;
  usd?: number;
  notes: string[];
  /** Warnings that change what the balance means: the phrase cannot move it. */
  alarms: string[];
  /** True when Tether has frozen the account this USDT sits on. */
  frozen?: boolean;
}

/** Order used when no prices are available: the coins this tool is mostly used for come first. */
const ASSET_ORDER: balances.Asset[] = ["USDT-TRON", "BTC", "USDT-ETH", "ETH", "TRX"];

function el(tag: string, className?: string, text?: string): JQuery<HTMLElement> {
  const node = $(document.createElement(tag));
  if (className) node.addClass(className);
  if (text !== undefined) node.text(text);
  return node;
}

const count = (n: number) => n.toLocaleString("en-US");

function plural(n: number, one: string, many = one + "s"): string {
  return `${count(n)} ${n === 1 ? one : many}`;
}

const dollars = (usd: number) =>
  usd.toLocaleString("en-US", { style: "currency", currency: "USD", maximumFractionDigits: usd < 1 ? 4 : 2 });

/** An exact amount with thousands separators in its whole part. */
function amountText(amount: bigint, asset: balances.Asset): string {
  const [whole, fraction] = balances.formatUnits(amount, balances.ASSET_INFO[asset].decimals).split(".");
  const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `${fraction ? `${grouped}.${fraction}` : grouped} ${balances.ASSET_INFO[asset].unit}`;
}

/** Which addresses a lookup covers. Tron and Ethereum share their keys, so each standard key is checked on both. */
function buildPlan(scan: finder.ScanResult, scope: Scope): Plan {
  const everything = scope !== "standard";
  const plan: Plan = { tron: [], ethereum: [], bitcoin: [], bitcoinAddresses: 0 };
  let chainKey = "";
  for (let k = 0; k < scan.count; k++) {
    const t = finder.keyTemplate(scan, k);
    const custom = t.group === "custom";
    const asTron = t.group === "tron" || custom || (t.group === "ethereum" && (t.standard || everything));
    const asEthereum = t.group === "ethereum" || custom || (t.group === "tron" && (t.standard || everything));
    if (asTron || asEthereum) {
      const hash = finder.toHex(scan.ethHash.subarray(k * 20, k * 20 + 20));
      if (asTron) plan.tron.push({ id: k, hash });
      if (asEthereum) plan.ethereum.push({ id: k, hash });
    }
    if ((t.group === "bitcoin" && (t.standard || everything)) || (custom && everything)) {
      // Keys are stored account by account, chain by chain, in address order.
      const key = `${scan.templateIndex[k]}/${scan.account[k]}/${scan.chain[k]}`;
      if (key !== chainKey) {
        plan.bitcoin.push({ ids: [], addresses: [] });
        chainKey = key;
      }
      plan.bitcoin[plan.bitcoin.length - 1].ids.push(k);
      plan.bitcoinAddresses++;
    }
  }
  return plan;
}

function planText(plan: Plan, scope: Scope): string {
  const bitcoin =
    scope === "exhaustive"
      ? `every one of ${plural(plan.bitcoinAddresses, "Bitcoin address", "Bitcoin addresses")}`
      : `Bitcoin addresses on ${plural(
          plan.bitcoin.length,
          "chain"
        )}, following each until ${BITCOIN_GAP} in a row have never been used`;
  return `This will look up ${plural(plan.tron.length, "Tron address", "Tron addresses")}, ${plural(
    plan.ethereum.length,
    "Ethereum address",
    "Ethereum addresses"
  )} and ${bitcoin}.`;
}

function csvCell(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

export function createBalancesPanel(): BalancesPanel {
  const $scope = $("#finder-balances-scope");
  const $plan = $("#finder-balances-plan");
  const $run = $("#finder-balances-run");
  const $cancel = $("#finder-balances-cancel");
  const $progress = $("#finder-balances-progress");
  const $out = $("#finder-balances-result");

  let scan: finder.ScanResult | undefined;
  let several = false;
  let running = false;
  /** Raised to abandon a lookup: by Cancel, or by a new scan replacing the result it was started for. */
  let generation = 0;

  const scope = () => String($scope.val() || "standard") as Scope;

  function renderPlan(): void {
    $plan.text(scan ? planText(buildPlan(scan, scope()), scope()) : "");
  }

  function setRunning(value: boolean): void {
    running = value;
    $run.prop("disabled", value);
    $scope.prop("disabled", value);
    $cancel.toggle(value);
  }

  function describeKey(scanned: finder.ScanResult, k: number): string {
    const wallet = several ? finder.keySource(scanned, k) : "";
    return `${wallet ? `${wallet}: ` : ""}${finder.pathToString(finder.keyPath(scanned, k))} (${finder.keyPosition(
      scanned,
      k
    )}). ${finder.keyTemplate(scanned, k).label}.`;
  }

  function render(
    scanned: finder.ScanResult,
    rows: Row[],
    prices: balances.Prices | undefined,
    summary: { checked: string; problems: string[]; usedEmpty: number[] }
  ): void {
    $out.empty();
    const funded = new Set(rows.map((row) => row.address)).size;
    $out.append(
      el(
        "div",
        "finder-headline",
        rows.length
          ? `Funds found on ${plural(funded, "address", "addresses")}. Highest value first.`
          : "No balance was found on the addresses that were looked up."
      )
    );

    if (rows.length) {
      const totals = el("ul");
      let grand = 0;
      for (const asset of ASSET_ORDER) {
        const mine = rows.filter((row) => row.asset === asset);
        if (!mine.length) continue;
        const sum = mine.reduce((total, row) => total + row.amount, BigInt(0));
        const frozen = mine.reduce((total, row) => (row.frozen ? total + row.amount : total), BigInt(0));
        const usd = mine.reduce((total, row) => total + (row.usd || 0), 0);
        grand += usd;
        totals.append(
          el(
            "li",
            undefined,
            `${balances.ASSET_INFO[asset].name}: ${amountText(sum, asset)}${prices ? `, about ${dollars(usd)}` : ""}${
              frozen > BigInt(0) ? `. FROZEN by Tether: ${amountText(frozen, asset)} of it` : ""
            }`
          )
        );
      }
      $out.append(totals);
      if (prices) $out.append(el("p", undefined, `Total: about ${dollars(grand)} at current prices.`));
    }

    // One warning box per address, however many coins it holds.
    const warned = new Map<string, string[]>();
    for (const row of rows) {
      if (!row.alarms.length) continue;
      const list = warned.get(row.address) || [];
      for (const text of row.alarms) if (!list.includes(text)) list.push(text);
      warned.set(row.address, list);
    }
    warned.forEach((texts, address) => {
      const alarm = el("div", "finder-error");
      alarm.append(el("div", "finder-verdict-title", `WARNING about ${address}`));
      for (const text of texts) alarm.append(el("div", undefined, text));
      $out.append(alarm);
    });

    if (rows.length) {
      const table = el("table", "finder-table");
      table.append(
        el("thead").append(
          el("tr").append(
            el("th", undefined, "#"),
            el("th", undefined, "Address"),
            el("th", undefined, "Holds"),
            el("th", "finder-amount", "Amount"),
            el("th", "finder-amount", "Value")
          )
        )
      );
      const body = el("tbody");
      rows.forEach((row, n) => {
        // Notes sit under the address, so the table stays narrow enough to read without scrolling sideways.
        const where = el("td", "finder-notes").append(
          el("div", "finder-address", row.address),
          el("div", "finder-position", describeKey(scanned, row.key))
        );
        if (row.alarms.length) where.append(el("div", "finder-warning", "See the warning above."));
        for (const note of row.notes) where.append(el("div", "finder-warning", note));
        body.append(
          el("tr", row.alarms.length ? "finder-row-alarm" : undefined).append(
            el("td", undefined, count(n + 1)),
            where,
            el("td", undefined, balances.ASSET_INFO[row.asset].name),
            el("td", "finder-amount", amountText(row.amount, row.asset)),
            el("td", "finder-amount", row.usd === undefined ? "" : dollars(row.usd))
          )
        );
      });
      table.append(body);
      $out.append(el("div", "finder-table-wrap").append(table));
    }

    $out.append(el("p", undefined, summary.checked).css("margin-top", "1em"));
    if (!prices && rows.length) {
      $out.append(
        el(
          "p",
          undefined,
          "Prices could not be fetched, so no dollar values are shown and the list is ordered coin by coin, largest amount first."
        )
      );
    }
    if (summary.problems.length) {
      const warn = el("div", "finder-error");
      warn.append(
        el("div", "finder-verdict-title", "Some addresses could NOT be looked up. They are not counted as empty.")
      );
      for (const problem of summary.problems) warn.append(el("div", undefined, problem));
      warn.append(el("div", undefined, "Click Look up balances again to retry."));
      $out.append(warn);
    }
    if (summary.usedEmpty.length) {
      const details = el("details");
      details.append(
        el(
          "summary",
          undefined,
          `${plural(
            summary.usedEmpty.length,
            "Bitcoin address",
            "Bitcoin addresses"
          )} with past transactions and nothing in ${summary.usedEmpty.length === 1 ? "it" : "them"} now`
        )
      );
      const list = el("ul");
      for (const k of summary.usedEmpty.slice(0, 500)) {
        list.append(
          el("li").append(
            el("span", "finder-address", finder.keyAddress(scanned, k, finder.keyTemplate(scanned, k).format)),
            document.createTextNode(` ${describeKey(scanned, k)}`)
          )
        );
      }
      details.append(list);
      $out.append(details);
    }

    if (rows.length) {
      const save = el("button", "button-outline", "Download these balances (CSV)").css("margin", "1em 0 0 0");
      save.on("click", () => {
        const lines = ["wallet,coin,amount,value_usd,address,path,derivation,notes"];
        for (const row of rows) {
          lines.push(
            [
              finder.keySource(scanned, row.key) || "",
              balances.ASSET_INFO[row.asset].name,
              balances.formatUnits(row.amount, balances.ASSET_INFO[row.asset].decimals),
              row.usd === undefined ? "" : row.usd.toFixed(2),
              row.address,
              finder.pathToString(finder.keyPath(scanned, row.key)),
              finder.keyTemplate(scanned, row.key).label,
              row.alarms.concat(row.notes).join(" "),
            ]
              .map(csvCell)
              .join(",")
          );
        }
        const url = URL.createObjectURL(new Blob([lines.join("\r\n") + "\r\n"], { type: "text/csv;charset=utf-8" }));
        const link = document.createElement("a");
        link.href = url;
        link.download = `wallet-balances-${new Date()
          .toISOString()
          .slice(0, 16)
          .replace(/[-:]/g, "")
          .replace("T", "-")}.csv`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60000);
      });
      $out.append(save);
    }
  }

  async function run(): Promise<void> {
    if (running || !scan) return;
    const scanned = scan;
    const chosen = scope();
    const mine = ++generation;
    const abandoned = () => mine !== generation;
    setRunning(true);
    $out.empty();
    $progress.empty().show();
    const lines: Record<string, JQuery<HTMLElement>> = {};
    for (const name of ["Tron", "Ethereum", "Bitcoin"]) {
      lines[name] = el("div", undefined, `${name}: waiting`);
      $progress.append(lines[name]);
    }
    const context = (name: string): balances.LookupContext => ({
      fetch: (url, init) => fetch(url, init),
      shouldCancel: abandoned,
      onProgress: (done, total) => lines[name].text(`${name}: ${count(done)} of ${count(total)} addresses`),
    });

    try {
      const plan = buildPlan(scanned, chosen);
      // Bitcoin addresses are written out here; Taproot ones take a moment each.
      let lastPause = Date.now();
      for (const chain of plan.bitcoin) {
        for (const k of chain.ids) {
          chain.addresses.push(finder.keyAddress(scanned, k, finder.keyTemplate(scanned, k).format));
        }
        if (Date.now() - lastPause > 50) {
          lines.Bitcoin.text("Bitcoin: preparing the addresses");
          await new Promise((resolve) => setTimeout(resolve, 0));
          lastPause = Date.now();
          if (abandoned()) throw new balances.LookupCancelled();
        }
      }

      const [tron, ethereum, bitcoin, prices] = await Promise.all([
        balances.lookupTron(plan.tron, context("Tron")).then((found) => {
          lines.Tron.text(`Tron: done, ${plural(plan.tron.length, "address", "addresses")}`);
          return found;
        }),
        balances.lookupEthereum(plan.ethereum, context("Ethereum")).then((found) => {
          lines.Ethereum.text(`Ethereum: done, ${plural(plan.ethereum.length, "address", "addresses")}`);
          return found;
        }),
        balances
          .lookupBitcoin(plan.bitcoin, { gap: chosen === "exhaustive" ? null : BITCOIN_GAP }, context("Bitcoin"))
          .then((found) => {
            lines.Bitcoin.text(
              `Bitcoin: done, ${plural(found.satoshi.size + found.failed.size, "address", "addresses")}`
            );
            return found;
          }),
        balances.fetchPrices({ fetch: (url, init) => fetch(url, init), shouldCancel: abandoned }).catch((e) => {
          if (e instanceof balances.LookupCancelled) throw e;
          return undefined;
        }),
      ]);

      const rows: Row[] = [];
      const value = (asset: balances.Asset, amount: bigint) =>
        prices
          ? balances.toNumber(amount, balances.ASSET_INFO[asset].decimals) * prices[balances.ASSET_INFO[asset].price]
          : undefined;
      const add = (
        k: number,
        asset: balances.Asset,
        amount: bigint | undefined,
        format: finder.AddressFormat,
        unconfirmed: boolean
      ) => {
        if (amount === undefined || !(amount > BigInt(0))) return;
        const usual = finder.keyTemplate(scanned, k).format;
        const notes: string[] = [];
        if (format !== usual) {
          notes.push(
            `This is the ${finder.FORMAT_LABEL[format]} form of a key whose path normally uses ${finder.FORMAT_LABEL[usual]}. Ordinary wallet apps will not show it.`
          );
        }
        if (unconfirmed) notes.push("This balance could not be confirmed with a second query.");
        rows.push({
          key: k,
          asset,
          amount,
          address: finder.keyAddress(scanned, k, format),
          usd: value(asset, amount),
          notes,
          alarms: [],
        });
      };
      for (const item of plan.tron) {
        add(item.id, "USDT-TRON", tron.token.get(item.id), "tron", tron.unconfirmed.has(item.id));
        add(item.id, "TRX", tron.native.get(item.id), "tron", tron.unconfirmed.has(item.id));
      }
      for (const item of plan.ethereum) {
        add(item.id, "USDT-ETH", ethereum.token.get(item.id), "eth", ethereum.unconfirmed.has(item.id));
        add(item.id, "ETH", ethereum.native.get(item.id), "eth", ethereum.unconfirmed.has(item.id));
      }
      const usedEmpty: number[] = [];
      for (const chain of plan.bitcoin) {
        for (const k of chain.ids) {
          const satoshi = bitcoin.satoshi.get(k);
          add(k, "BTC", satoshi, finder.keyTemplate(scanned, k).format, bitcoin.unconfirmed.has(k));
          if (bitcoin.used.has(k) && satoshi !== undefined && !(satoshi > BigInt(0))) usedEmpty.push(k);
        }
      }

      // A Tron account can hold funds its own key no longer controls. Check every funded one.
      lines.Tron.text("Tron: checking who controls the funded accounts");
      const controls = new Map<number, balances.TronControl | undefined>();
      for (const row of rows) {
        if ((row.asset !== "USDT-TRON" && row.asset !== "TRX") || controls.has(row.key)) continue;
        const hash = finder.toHex(scanned.ethHash.subarray(row.key * 20, row.key * 20 + 20));
        try {
          controls.set(row.key, await balances.tronControl(hash, context("Tron")));
        } catch (e) {
          if (e instanceof balances.LookupCancelled) throw e;
          controls.set(row.key, undefined);
        }
      }
      for (const row of rows) {
        if (row.asset !== "USDT-TRON" && row.asset !== "TRX") continue;
        const control = controls.get(row.key);
        if (!control) {
          row.notes.push("Could not check who controls this account.");
        } else if (!control.ownerIsSelf) {
          row.alarms.push(
            `Control of this account has been assigned to ${
              control.owners.length === 1 ? "another address" : "other addresses"
            } (${control.owners.join(
              ", "
            )}). This wallet's key, and so its recovery phrase, cannot move these funds. Do not send TRX to it “to cover fees”: a published phrase for an account like this is a known scam.`
          );
        } else if (!control.activeIsSelf) {
          row.notes.push(
            "Sending from this account needs a signature this wallet's key cannot give alone, though its key can change that."
          );
        } else if (!control.activated) {
          row.notes.push(
            "This account has never been activated: it needs a little TRX before anything can be sent from it."
          );
        }
      }
      lines.Tron.text(`Tron: done, ${plural(plan.tron.length, "address", "addresses")}`);

      // Tether can freeze an account. The USDT then stays visible but cannot be sent by anyone.
      for (const row of rows) {
        if (row.asset !== "USDT-TRON" && row.asset !== "USDT-ETH") continue;
        const hash = finder.toHex(scanned.ethHash.subarray(row.key * 20, row.key * 20 + 20));
        try {
          row.frozen =
            row.asset === "USDT-TRON"
              ? await balances.usdtFrozenOnTron(hash, context("Tron"))
              : await balances.usdtFrozenOnEthereum(hash, context("Ethereum"));
          if (row.frozen) {
            row.alarms.push(
              "Tether has FROZEN this address: it is on the USDT freeze list. The USDT on it cannot be moved by anyone, whatever key or recovery phrase they hold, unless Tether lifts the freeze."
            );
          }
        } catch (e) {
          if (e instanceof balances.LookupCancelled) throw e;
          row.notes.push("Could not check whether Tether has frozen this address.");
        }
      }
      lines.Tron.text(`Tron: done, ${plural(plan.tron.length, "address", "addresses")}`);
      lines.Ethereum.text(`Ethereum: done, ${plural(plan.ethereum.length, "address", "addresses")}`);

      if (prices) {
        rows.sort((a, b) => (b.usd || 0) - (a.usd || 0) || (a.amount < b.amount ? 1 : a.amount > b.amount ? -1 : 0));
      } else {
        rows.sort(
          (a, b) =>
            ASSET_ORDER.indexOf(a.asset) - ASSET_ORDER.indexOf(b.asset) ||
            (a.amount < b.amount ? 1 : a.amount > b.amount ? -1 : 0)
        );
      }

      const problems: string[] = [];
      const firstReason = (failed: Map<number, string>) => Array.from(failed.values())[0];
      if (tron.failed.size)
        problems.push(`${plural(tron.failed.size, "Tron address", "Tron addresses")}: ${firstReason(tron.failed)}.`);
      if (ethereum.failed.size) {
        problems.push(
          `${plural(ethereum.failed.size, "Ethereum address", "Ethereum addresses")}: ${firstReason(ethereum.failed)}.`
        );
      }
      if (bitcoin.failed.size) {
        problems.push(
          `${plural(bitcoin.failed.size, "Bitcoin address", "Bitcoin addresses")}: ${firstReason(bitcoin.failed)}.`
        );
      }
      const checked = `Looked up ${plural(tron.native.size, "Tron address", "Tron addresses")}, ${plural(
        ethereum.native.size,
        "Ethereum address",
        "Ethereum addresses"
      )} and ${plural(
        bitcoin.satoshi.size,
        "Bitcoin address",
        "Bitcoin addresses"
      )} at ${new Date().toLocaleString()}.${
        bitcoin.skipped
          ? ` ${plural(
              bitcoin.skipped,
              "further Bitcoin address lies",
              "further Bitcoin addresses lie"
            )} beyond ${BITCOIN_GAP} unused in a row and ${
              bitcoin.skipped === 1 ? "was" : "were"
            } not looked up, which is where wallets stop too.`
          : ""
      }${prices ? " Dollar values use current CoinGecko prices and are approximate." : ""}`;
      if (abandoned()) return;
      render(scanned, rows, prices, { checked, problems, usedEmpty });
    } catch (e) {
      // After Cancel, or once a new scan has replaced this one, the card has already been updated.
      if (abandoned()) return;
      $out
        .empty()
        .append(el("div", "finder-error", `The lookup stopped: ${e instanceof Error ? e.message : String(e)}`));
    } finally {
      if (!abandoned()) {
        $progress.hide();
        setRunning(false);
      }
    }
  }

  $run.on("click", (e) => {
    e.preventDefault();
    void run();
  });
  $cancel.on("click", (e) => {
    e.preventDefault();
    generation++;
    setRunning(false);
    $progress.hide();
    $out.empty().append(el("div", "finder-error", "Lookup cancelled. No balances are shown."));
  });
  $scope.on("change", renderPlan);

  return {
    show(next, severalWallets) {
      generation++;
      scan = next;
      several = severalWallets;
      setRunning(false);
      $out.empty();
      $progress.empty().hide();
      renderPlan();
    },
    clear() {
      generation++;
      scan = undefined;
      setRunning(false);
      $out.empty();
      $progress.empty().hide();
      $plan.text("");
    },
  };
}
