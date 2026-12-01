/**
 * Address Finder screen: connects the page to the engine in addressFinder.ts.
 *
 * Everything shown here is computed in the browser from public keys read from the device. This file makes no
 * network requests.
 */
import $ from "jquery";

import * as finder from "./addressFinder";

export interface FinderHost {
  /** The wallet the sandbox is currently paired with, if any. */
  getWallet(): any;
  /** Opens the browser's USB device picker and pairs a KeepKey. */
  pairKeepKey(): Promise<any>;
}

const PAGE_SIZE = 100;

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

function duration(seconds: number): string {
  if (seconds < 50) return "under a minute";
  const minutes = Math.round(seconds / 60);
  return minutes <= 1 ? "about a minute" : `about ${minutes} minutes`;
}

function friendlyError(e: unknown): string {
  const failure = e as { message_type?: string; message?: { code?: number } } | null;
  const code = failure && failure.message_type === "FAILURE" && failure.message ? failure.message.code : undefined;
  if (code === 7) return "Wrong PIN. Click Scan to try again.";
  if (code === 6) return "PIN entry was cancelled.";
  if (code === 11) return "This KeepKey has not been set up with a recovery phrase yet, so it has no addresses.";
  return finder.describeError(e);
}

/** Where a key sits on its path, in words. */
function position(result: finder.ScanResult, k: number): string {
  const t = finder.keyTemplate(result, k);
  const has = (v: string) => t.pattern.split("/").some((part) => part.replace("'", "") === v);
  const parts: string[] = [];
  if (has("a")) parts.push(`account ${result.account[k]}`);
  if (has("c")) parts.push(result.chain[k] === 0 ? "receiving" : "change");
  if (has("i")) parts.push(`address ${result.index[k]}`);
  return parts.join(", ");
}

/** "Bitcoin Legacy (1…)" without the example in brackets, for table cells. */
function shortFormat(format: finder.AddressFormat): string {
  return finder.FORMAT_LABEL[format].replace(/ \(.*\)$/, "");
}

function verdictHeadline(found: number, searchable: number): string {
  if (searchable === 0) return "None of the entries could be checked.";
  if (searchable === 1) {
    return found ? "This address belongs to this KeepKey." : "This address was not found on this KeepKey.";
  }
  if (found === searchable) return `All ${searchable} addresses belong to this KeepKey.`;
  if (found === 0) return `None of the ${searchable} addresses were found on this KeepKey.`;
  return `${found} of ${searchable} addresses belong to this KeepKey.`;
}

export interface AddressFinder {
  /** Re-reads the paired device; call when the screen is shown. */
  refresh(): Promise<void>;
  /** True while a scan is reading public keys from the device. */
  isScanning(): boolean;
}

export function initAddressFinder(host: FinderHost): AddressFinder {
  const $status = $("#finder-status-text");
  const $indicator = $("#finder-status-indicator");
  const $deviceNote = $("#finder-device-note");
  const $targets = $("#finder-targets");
  const $targetFeedback = $("#finder-targets-feedback");
  const $accounts = $("#finder-accounts");
  const $addresses = $("#finder-addresses");
  const $scope = $("#finder-scope");
  const $custom = $("#finder-custom");
  const $plan = $("#finder-plan");
  const $scan = $("#finder-scan");
  const $cancel = $("#finder-cancel");
  const $progress = $("#finder-progress");
  const $progressFill = $("#finder-bar-fill");
  const $progressText = $("#finder-progress-text");
  const $error = $("#finder-error");
  const $results = $("#finder-results");
  const $verdicts = $("#finder-verdicts");
  const $coverage = $("#finder-coverage");
  const $view = $("#finder-view");
  const $format = $("#finder-format");
  const $tableBody = $("#finder-table tbody");
  const $pageInfo = $("#finder-page-info");
  const $settings = $accounts.add($addresses).add($scope).add($custom);

  let result: finder.ScanResult | undefined;
  let checks: finder.CrossCheck[] = [];
  /** The device's reported settings, read when the screen is shown or a device is paired. */
  let features: any;
  /** Passphrase setting of the device when `result` was scanned. */
  let scannedWithPassphrase: boolean | undefined;
  let busy = false;
  let scanning = false;
  let cancelRequested = false;
  /** Keys shown by the current list filter, and the page being shown. */
  let visible = new Uint32Array(0);
  let page = 0;

  function showError(message: string): void {
    $error.text(message).toggle(!!message);
  }

  /** Locks the controls while the device or a long computation is in use. */
  function setBusy(value: boolean, withProgress = value): void {
    busy = value;
    $("#finder-pair, #finder-scan, #finder-recheck, #finder-download-standard, #finder-download-all").prop(
      "disabled",
      value
    );
    $settings.prop("disabled", value);
    $cancel.toggle(withProgress);
    $progress.toggle(withProgress);
  }

  function setProgress(fraction: number, text: string): void {
    $progressFill.css("width", `${Math.max(0, Math.min(1, fraction)) * 100}%`);
    $progressText.text(text);
  }

  /*
   * ── Step 1: the device ──────────────────────────────────────────────────────────────────────────────────────────
   */

  async function refresh(): Promise<void> {
    if (busy) return;
    const wallet = host.getWallet();
    features = undefined;
    $deviceNote.hide().empty();
    if (!wallet) {
      $indicator.removeClass("connected");
      $status.text("Not connected");
      return;
    }
    try {
      features = typeof wallet.getFeatures === "function" ? await wallet.getFeatures(true) : undefined;
    } catch (e) {
      $indicator.removeClass("connected");
      $status.text(`Could not read the device: ${friendlyError(e)}`);
      return;
    }
    $indicator.addClass("connected");
    if (!features) {
      $status.text("Connected");
      return;
    }
    const version = [features.majorVersion, features.minorVersion, features.patchVersion]
      .filter((n) => n !== undefined)
      .join(".");
    $status.text(`Connected: ${features.label || "KeepKey"}${version ? `, firmware ${version}` : ""}`);

    if (features.bootloaderMode) {
      $deviceNote.text(
        "This KeepKey is in firmware-update mode. Unplug it, plug it back in without holding the button, and pair again."
      );
    } else if (features.initialized === false) {
      $deviceNote.text("This KeepKey has not been set up with a recovery phrase yet, so it has no addresses.");
    } else if (features.passphraseProtection) {
      const forget = el("button", "button-outline", "Forget passphrase").css("margin", "0.8em 0 0 0");
      forget.on("click", async () => {
        if (busy) return;
        try {
          await wallet.clearSession();
          $deviceNote.append(
            el("div", "finder-ok", "Passphrase forgotten. The KeepKey will ask for it again on the next scan.")
          );
        } catch (e) {
          showError(friendlyError(e));
        }
      });
      $deviceNote.append(
        el(
          "div",
          undefined,
          "Passphrase protection is ON. The KeepKey will ask for your passphrase. Every passphrase opens a separate wallet with completely different addresses, and a scan covers only the passphrase you type. To scan another one, click Forget passphrase and scan again."
        ),
        forget
      );
    } else {
      $deviceNote.text(
        "Passphrase protection is OFF, so this scan covers the wallet without a passphrase. If this recovery phrase was ever used with a passphrase, those addresses are a separate wallet and will not appear until passphrase protection is switched on in the KeepKey's settings."
      );
    }
    $deviceNote.show();
  }

  /*
   * ── Step 2: addresses to look for ───────────────────────────────────────────────────────────────────────────────
   */

  function readTargets(): finder.Target[] {
    return finder.parseTargets(String($targets.val() || ""));
  }

  function renderTargetFeedback(): void {
    $targetFeedback.empty();
    for (const target of readTargets()) {
      const line = el("div", target.searchable ? "finder-ok" : "finder-bad");
      line.append(el("span", "finder-address", target.input));
      line.append(document.createTextNode(` ${target.searchable ? "✓" : "✗"} ${target.description}`));
      if (target.warning) line.append(el("div", "finder-warning", target.warning));
      $targetFeedback.append(line);
    }
  }

  /*
   * ── Step 3: how far to look ─────────────────────────────────────────────────────────────────────────────────────
   */

  function readSettings(): { templates: finder.PathTemplate[]; range?: finder.ScanRange; problems: string[] } {
    const problems: string[] = [];
    const custom = finder.customTemplates(String($custom.val() || ""));
    problems.push(...custom.errors.map((message) => `Custom path: ${message}`));
    let templates = finder.standardTemplates();
    if ($scope.val() === "all") templates = templates.concat(finder.unusualTemplates());
    templates = finder.dedupeTemplates(templates.concat(custom.templates));

    const accounts = Number($accounts.val());
    const addresses = Number($addresses.val());
    if (!Number.isInteger(accounts) || accounts < 1) problems.push("Accounts must be a whole number, 1 or more.");
    if (!Number.isInteger(addresses) || addresses < 1) {
      problems.push("Addresses per account must be a whole number, 1 or more.");
    }
    if (problems.length) return { templates, problems };

    const range = { accounts, addresses };
    const keys = finder.countKeys(templates, range);
    if (keys > finder.MAX_KEYS) {
      problems.push(
        `That is ${count(keys)} keys, more than the ${count(
          finder.MAX_KEYS
        )} one scan can hold. Lower the accounts or addresses, or choose standard paths only.`
      );
      return { templates, problems };
    }
    return { templates, range, problems };
  }

  function renderPlan(): void {
    const { templates, range, problems } = readSettings();
    $plan.empty();
    for (const problem of problems) $plan.append(el("div", "finder-bad", problem));
    if (!range) return;
    const plan = finder.planScan(templates, range);
    const seconds = plan.keys / 2500 + plan.deviceCalls * 0.1;
    $plan.append(
      el(
        "div",
        undefined,
        `This scan covers the first ${plural(range.accounts, "account")} and the first ${plural(
          range.addresses,
          "address",
          "addresses"
        )} in each, on ${plural(templates.length, "path pattern")}: ${count(
          plan.keys
        )} keys, checked in six address formats (${count(plan.keys * 6)} addresses). The KeepKey answers ${plural(
          plan.deviceCalls,
          "request"
        )}; expect ${duration(seconds)}.`
      )
    );
  }

  /*
   * ── Results: the full list ──────────────────────────────────────────────────────────────────────────────────────
   */

  function renderPage(): void {
    if (!result) return;
    const scanned = result;
    const pages = Math.max(1, Math.ceil(visible.length / PAGE_SIZE));
    page = Math.max(0, Math.min(pages - 1, page));
    const chosenFormat = String($format.val() || "usual");
    const last = Math.min(visible.length, (page + 1) * PAGE_SIZE);
    $tableBody.empty();
    for (let n = page * PAGE_SIZE; n < last; n++) {
      const k = visible[n];
      const t = finder.keyTemplate(scanned, k);
      const format = chosenFormat === "usual" ? t.format : (chosenFormat as finder.AddressFormat);
      $tableBody.append(
        el("tr").append(
          el("td", undefined, count(n + 1)),
          el("td").append(
            el("div", "finder-address", finder.pathToString(finder.keyPath(scanned, k))),
            el("div", "finder-position", position(scanned, k))
          ),
          el("td", "finder-address", finder.keyAddress(scanned, k, format)),
          el("td", undefined, shortFormat(format))
        )
      );
    }
    $pageInfo.text(
      visible.length
        ? `Rows ${count(page * PAGE_SIZE + 1)} to ${count(last)} of ${count(visible.length)} (page ${count(
            page + 1
          )} of ${count(pages)})`
        : "Nothing to show for this choice."
    );
    $("#finder-prev").prop("disabled", page === 0);
    $("#finder-next").prop("disabled", page >= pages - 1);
  }

  function applyFilter(): void {
    if (!result) return;
    const scanned = result;
    const choice = String($view.val() || "standard:tron");
    const wanted = scanned.runs.map((run, n) => {
      if (choice === "everything") return true;
      if (choice === "unusual") return !run.template.standard;
      if (choice.startsWith("standard:")) return run.template.standard && run.template.group === choice.slice(9);
      return choice === `pattern:${n}`;
    });
    const keys: number[] = [];
    for (let k = 0; k < scanned.count; k++) if (wanted[scanned.templateIndex[k]]) keys.push(k);
    visible = Uint32Array.from(keys);
    page = 0;
    renderPage();
  }

  function renderViewOptions(): void {
    if (!result) return;
    const previous = String($view.val() || "");
    $view.empty();
    const option = (value: string, text: string) => $view.append(el("option", undefined, text).attr("value", value));
    option("standard:tron", "Tron (TRX and USDT): standard paths");
    option("standard:bitcoin", "Bitcoin: standard paths");
    option("standard:ethereum", "Ethereum (ETH and USDT): standard paths");
    if (result.runs.some((r) => !r.template.standard)) option("unusual", "Unusual, legacy and wrong-chain paths");
    option("everything", "Every key that was scanned");
    result.runs.forEach((run, n) => option(`pattern:${n}`, `${run.template.pattern}  ${run.template.label}`));
    if (previous && $view.find(`option[value="${previous}"]`).length) $view.val(previous);
  }

  /*
   * ── Results: what was checked ───────────────────────────────────────────────────────────────────────────────────
   */

  function renderCoverage(): void {
    if (!result) return;
    const scanned = result;
    $coverage.empty();

    const disagreements = checks.filter((c) => c.status === "DISAGREE");
    const agreed = checks.filter((c) => c.status === "agree");
    const unavailable = checks.filter((c) => c.status === "unavailable");
    if (disagreements.length) {
      const alarm = el("div", "finder-error");
      alarm.append(
        el(
          "div",
          "finder-verdict-title",
          "WARNING: the KeepKey reports different addresses than this page computed. Do not rely on this list."
        )
      );
      for (const c of disagreements) {
        alarm.append(el("div", "finder-address", `${c.path}: computed ${c.computed}, KeepKey says ${c.device}`));
      }
      $coverage.append(alarm);
    }
    let checkText = `Checked against the device: the KeepKey itself was asked for ${plural(
      checks.length,
      "address",
      "addresses"
    )}, the first and the last of each standard path. ${count(agreed.length)} agree with the computed list`;
    if (disagreements.length) checkText += `, ${count(disagreements.length)} DISAGREE`;
    checkText += unavailable.length ? `, and ${count(unavailable.length)} it could not answer:` : ".";
    $coverage.append(el("p", undefined, checkText));
    if (unavailable.length) {
      const list = el("ul");
      for (const c of unavailable) {
        list.append(el("li", undefined, `${c.path}, ${finder.FORMAT_LABEL[c.format]}: ${c.detail || "no answer"}`));
      }
      $coverage.append(list);
    }

    const failed = scanned.runs.filter((r) => r.error);
    let coveredText = `Covered: ${count(scanned.count)} keys, each in six address formats (${count(
      scanned.count * 6
    )} addresses). First ${plural(scanned.range.accounts, "account")}, first ${plural(
      scanned.range.addresses,
      "address",
      "addresses"
    )} in each, receiving and change, on ${plural(scanned.runs.length - failed.length, "path pattern")}.`;
    if (scannedWithPassphrase === true) {
      coveredText += " Passphrase protection was ON: this is the wallet for the passphrase typed for this scan.";
    } else if (scannedWithPassphrase === false) {
      coveredText += " Passphrase protection was OFF: this is the wallet without a passphrase.";
    }
    $coverage.append(el("p", undefined, coveredText));
    if (failed.length) {
      const warn = el("div", "finder-error");
      warn.append(
        el("div", undefined, `The KeepKey refused ${plural(failed.length, "path pattern")}, so they are NOT covered:`)
      );
      for (const run of failed) warn.append(el("div", "finder-address", `${run.template.pattern}: ${run.error}`));
      $coverage.append(warn);
    }

    const details = el("details");
    details.append(el("summary", undefined, "Path patterns that were scanned"));
    const table = el("table", "finder-table");
    table.append(
      el("thead").append(
        el("tr").append(
          el("th", undefined, "Pattern"),
          el("th", undefined, "Used by"),
          el("th", undefined, "Keys"),
          el("th", undefined, "Status")
        )
      )
    );
    const body = el("tbody");
    for (const run of scanned.runs) {
      body.append(
        el("tr").append(
          el("td", "finder-address", run.template.pattern),
          el("td", undefined, run.template.label + (run.template.standard ? "" : " (unusual)")),
          el("td", undefined, count(run.scanned)),
          el("td", undefined, run.error ? `Refused: ${run.error}` : "Scanned")
        )
      );
    }
    table.append(body);
    details.append(el("div", "finder-table-wrap").append(table));
    details.append(
      el(
        "p",
        undefined,
        "In a pattern, a is the account number, c is 0 for receiving and 1 for change, and i is the address number."
      ).css("margin-top", "1em")
    );
    $coverage.append(details);

    const limits = el("div", "finder-note");
    limits.append(el("div", undefined, "What no scan of this device can cover:"));
    limits.append(
      el("ul").append(
        el("li", undefined, "wallets behind a passphrase other than the one in use during the scan;"),
        el(
          "li",
          undefined,
          "accounts or addresses numbered beyond the range chosen in step 3 (the numbers have no upper limit, so raise them to look further);"
        ),
        el(
          "li",
          undefined,
          "addresses that do not come from this recovery phrase at all: exchange deposit addresses, multi-signature wallets, smart contracts, or another wallet."
        )
      )
    );
    $coverage.append(limits);
  }

  /*
   * ── Results: the addresses that were looked for ─────────────────────────────────────────────────────────────────
   */

  function foundCard(scanned: finder.ScanResult, match: finder.Match): JQuery<HTMLElement> {
    const t = finder.keyTemplate(scanned, match.key);
    const path = finder.keyPath(scanned, match.key);
    const card = el("div", "finder-verdict found");
    card.append(el("div", "finder-verdict-title", "FOUND: belongs to this KeepKey"));
    card.append(el("div", "finder-address", match.target.input));
    card.append(el("div", undefined, match.target.description));
    card.append(
      el("div", undefined, `Path ${finder.pathToString(path)} (${position(scanned, match.key)}). ${t.label}.`)
    );
    if (match.format && match.format !== t.format) {
      card.append(
        el(
          "div",
          "finder-warning",
          `Unusual: the usual format on this path is ${finder.FORMAT_LABEL[t.format]}, and this address is the ${
            finder.FORMAT_LABEL[match.format]
          } form of the same key. Ordinary wallet apps will not show it, although the KeepKey holds its key.`
        )
      );
    } else if (!match.format) {
      card.append(
        el(
          "div",
          "finder-warning",
          "This is another blockchain's address for a key this KeepKey holds. The Bitcoin, Ethereum and Tron forms of the same key are in the list below."
        )
      );
    } else if (!t.standard) {
      card.append(
        el(
          "div",
          "finder-warning",
          "This path is not one that mainstream wallet apps use by default, so they may not show this address."
        )
      );
    }
    if (match.target.warning) card.append(el("div", "finder-warning", match.target.warning));

    const format = match.format;
    if (format) {
      const outcome = el("div", "finder-confirm");
      const button = el("button", "button-outline", "Show this address on the KeepKey's screen").css(
        "margin",
        "0.8em 0 0 0"
      );
      button.on("click", async () => {
        if (busy) return;
        outcome.text(
          "Look at the KeepKey: it is displaying the address. Compare it with the one above, then press its button."
        );
        try {
          const shown = await finder.deviceAddress(host.getWallet(), path, format, true);
          outcome.text(
            finder.sameAddress(shown, finder.keyAddress(scanned, match.key, format), format)
              ? `Confirmed by the KeepKey: it displayed ${shown}.`
              : `MISMATCH: the KeepKey displayed ${shown}, which is not the address above. Do not rely on this result.`
          );
        } catch (err) {
          outcome.text(`The KeepKey did not display it: ${friendlyError(err)}`);
        }
      });
      card.append(button, outcome);
    }
    return card;
  }

  async function renderVerdicts(): Promise<void> {
    if (!result) return;
    const scanned = result;
    const targets = readTargets();
    $verdicts.empty();
    if (!targets.length) {
      $verdicts.append(
        el(
          "p",
          undefined,
          "No addresses were entered in step 2, so nothing was looked up. The full list is below. To check an address, paste it in step 2 and click the button under this box; no new scan is needed."
        )
      );
      return;
    }
    $verdicts.append(el("p", undefined, "Checking the addresses."));
    const matches = await finder.findMatches(scanned, targets, (done, total) =>
      $verdicts.text(`Checking the addresses: ${Math.floor((done / total) * 100)}%`)
    );
    $verdicts.empty();

    const searchable = targets.filter((t) => t.searchable);
    const found = searchable.filter((t) => matches.some((m) => m.target === t));
    $verdicts.append(el("div", "finder-headline", verdictHeadline(found.length, searchable.length)));

    for (const target of targets) {
      const mine = matches.filter((m) => m.target === target);
      if (mine.length) {
        for (const match of mine) $verdicts.append(foundCard(scanned, match));
        continue;
      }
      const card = el("div", `finder-verdict ${target.searchable ? "missing" : "skipped"}`);
      card.append(el("div", "finder-verdict-title", target.searchable ? "NOT FOUND" : "Could not be checked"));
      card.append(el("div", "finder-address", target.input));
      card.append(
        el(
          "div",
          undefined,
          target.searchable
            ? `${target.description}. Not among the ${count(scanned.count)} keys checked.`
            : target.description
        )
      );
      if (target.warning) card.append(el("div", "finder-warning", target.warning));
      $verdicts.append(card);
    }

    if (found.length < searchable.length) {
      const why = el("div", "finder-note");
      why.append(
        el(
          "div",
          undefined,
          "“Not found” means the address is not in the range that was checked. It can still be yours if:"
        )
      );
      why.append(
        el("ul").append(
          el("li", undefined, "it sits further along: raise the accounts or addresses in step 3 and scan again;"),
          el(
            "li",
            undefined,
            scannedWithPassphrase
              ? "it belongs to a different passphrase than the one you typed for this scan;"
              : "it belongs to a passphrase wallet (see the note in step 1);"
          ),
          el(
            "li",
            undefined,
            "it was created from a different recovery phrase, or by an exchange, a multi-signature setup or a smart contract."
          )
        )
      );
      $verdicts.append(why);
    }
  }

  async function download(kind: "standard" | "all", $button: JQuery<HTMLElement>): Promise<void> {
    if (busy || !result) return;
    const scanned = result;
    const label = $button.text();
    setBusy(true, false);
    try {
      // Built in pieces so that a large list never has to exist as one enormous string.
      const pieces = [(kind === "standard" ? finder.CSV_HEADER_STANDARD : finder.CSV_HEADER_ALL) + "\r\n"];
      let lines: string[] = [];
      let lastPause = Date.now();
      for (let k = 0; k < scanned.count; k++) {
        if (kind === "all") lines.push(finder.csvRowAll(scanned, k));
        else if (finder.keyTemplate(scanned, k).standard) lines.push(finder.csvRowStandard(scanned, k));
        if (lines.length >= 2000) {
          pieces.push(lines.join("\r\n") + "\r\n");
          lines = [];
        }
        if (Date.now() - lastPause > 60) {
          $button.text(`Preparing: ${Math.floor((k / scanned.count) * 100)}%`);
          await new Promise((resolve) => setTimeout(resolve, 0));
          lastPause = Date.now();
        }
      }
      if (lines.length) pieces.push(lines.join("\r\n") + "\r\n");
      const blob = new Blob(pieces, { type: "text/csv;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const stamp = new Date().toISOString().slice(0, 16).replace(/[-:]/g, "").replace("T", "-");
      const link = document.createElement("a");
      link.href = url;
      link.download = `keepkey-addresses-${kind === "standard" ? "standard" : "all-formats"}-${stamp}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } finally {
      $button.text(label);
      setBusy(false);
    }
  }

  /*
   * ── Step 4: scanning ────────────────────────────────────────────────────────────────────────────────────────────
   */

  function clearResults(): void {
    result = undefined;
    checks = [];
    visible = new Uint32Array(0);
    $results.hide();
    $verdicts.empty();
    $coverage.empty();
    $tableBody.empty();
  }

  async function runScan(): Promise<void> {
    if (busy) return;
    showError("");
    const wallet = host.getWallet();
    if (!wallet) {
      showError("Connect your KeepKey first (step 1).");
      return;
    }
    const { templates, range, problems } = readSettings();
    if (!range) {
      showError(problems.join(" "));
      return;
    }

    // Results on screen must always belong to the latest scan of the current device.
    clearResults();
    cancelRequested = false;
    setBusy(true);
    setProgress(0, "Waiting for the KeepKey. If it asks for your PIN or passphrase, enter it.");
    const started = Date.now();
    scanning = true;
    try {
      const scanned = await finder.scan({
        device: wallet,
        templates,
        range,
        shouldCancel: () => cancelRequested,
        onProgress: (p) => {
          const elapsed = (Date.now() - started) / 1000;
          const left = p.done > 0 ? (elapsed / p.done) * (p.total - p.done) : 0;
          setProgress(
            p.done / p.total,
            `${count(p.done)} of ${count(p.total)} keys (${Math.floor((p.done / p.total) * 100)}%), ${duration(
              left
            )} left. Now on ${p.template.pattern}.`
          );
        },
      });
      setProgress(1, "Asking the KeepKey itself for a sample of addresses, to check the list against it.");
      const crossChecks = await finder.crossCheck(wallet, scanned);
      scanning = false;
      result = scanned;
      checks = crossChecks;
      scannedWithPassphrase = features ? !!features.passphraseProtection : undefined;
      renderCoverage();
      renderViewOptions();
      applyFilter();
      $results.show();
      await renderVerdicts();
      $results[0].scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      showError(
        cancelRequested || err instanceof finder.ScanCancelled
          ? "Scan cancelled. No results were kept."
          : `The scan stopped: ${friendlyError(err)}`
      );
    } finally {
      scanning = false;
      setBusy(false);
    }
  }

  /*
   * ── Wiring ──────────────────────────────────────────────────────────────────────────────────────────────────────
   */

  $("#finder-pair").on("click", async (e) => {
    e.preventDefault();
    showError("");
    clearResults();
    try {
      await host.pairKeepKey();
    } catch (err) {
      showError(
        `Pairing failed (${friendlyError(err).replace(
          /[.\s]+$/,
          ""
        )}). Check that the KeepKey is plugged in, that no other KeepKey app is open, and that you are using Chrome or Edge.`
      );
    }
    await refresh();
  });

  $targets.on("input", renderTargetFeedback);
  $settings.on("input change", renderPlan);

  $scan.on("click", (e) => {
    e.preventDefault();
    void runScan();
  });

  $cancel.on("click", async (e) => {
    e.preventDefault();
    cancelRequested = true;
    setProgress(0, "Cancelling.");
    const wallet = host.getWallet();
    try {
      // Releases a request that is waiting on the device (a PIN prompt, for instance).
      if (wallet && typeof wallet.cancel === "function") await wallet.cancel();
    } catch (err) {
      console.warn("Cancel request failed", err);
    }
  });

  $("#finder-recheck").on("click", async (e) => {
    e.preventDefault();
    if (busy || !result) return;
    setBusy(true, false);
    try {
      await renderVerdicts();
    } finally {
      setBusy(false);
    }
  });

  $view.on("change", applyFilter);
  $format.on("change", renderPage);
  $("#finder-prev").on("click", (e) => {
    e.preventDefault();
    page--;
    renderPage();
  });
  $("#finder-next").on("click", (e) => {
    e.preventDefault();
    page++;
    renderPage();
  });
  $("#finder-download-standard").on("click", function (e) {
    e.preventDefault();
    void download("standard", $(this));
  });
  $("#finder-download-all").on("click", function (e) {
    e.preventDefault();
    void download("all", $(this));
  });

  renderPlan();
  return { refresh, isScanning: () => scanning };
}
