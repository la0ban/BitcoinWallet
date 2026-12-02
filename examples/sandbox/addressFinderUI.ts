/**
 * Address Finder screen: connects the page to the engine in addressFinder.ts.
 *
 * The addresses shown here are computed in the browser, from public keys read from a KeepKey or from a public-keys
 * file. This file makes no network requests; balance lookups live in addressFinderBalancesUI.ts.
 */
import $ from "jquery";

import * as finder from "./addressFinder";
import { createBalancesPanel } from "./addressFinderBalancesUI";
import * as phrase from "./phraseKeys";

export interface FinderHost {
  /** The wallet the sandbox is currently paired with, if any. */
  getWallet(): any;
  /** Opens the browser's USB device picker and pairs a KeepKey. */
  pairKeepKey(): Promise<any>;
}

export interface AddressFinder {
  /** Re-reads the paired device; call when the screen is shown. */
  refresh(): Promise<void>;
  /** True while a scan is reading public keys from the device. */
  isScanning(): boolean;
}

/** One wallet to scan: a paired device, or one wallet of a public-keys file. */
interface Source {
  /** Shown next to results. Absent for a device. */
  label?: string;
  keys: finder.PublicKeySource;
  /** Present only for a device, which can be asked for its own addresses. */
  device?: any;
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

/** "Bitcoin Legacy (1…)" without the example in brackets, for table cells. */
function shortFormat(format: finder.AddressFormat): string {
  return finder.FORMAT_LABEL[format].replace(/ \(.*\)$/, "");
}

function verdictHeadline(found: number, searchable: number, owner: string, where: string): string {
  if (searchable === 0) return "None of the entries could be checked.";
  if (searchable === 1) {
    return found ? `This address belongs to ${owner}.` : `This address was not found ${where}.`;
  }
  if (found === searchable) return `All ${searchable} addresses belong to ${owner}.`;
  if (found === 0) return `None of the ${searchable} addresses were found ${where}.`;
  return `${found} of ${searchable} addresses belong to ${owner}.`;
}

export function initAddressFinder(host: FinderHost): AddressFinder {
  const $status = $("#finder-status-text");
  const $indicator = $("#finder-status-indicator");
  const $deviceNote = $("#finder-device-note");
  const $fileInput = $("#finder-file");
  const $fileStatus = $("#finder-file-status");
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
  /** A loaded public-keys file. While one is loaded, scans use it and not the device. */
  let file: phrase.PublicKeysFile | undefined;
  let fileName = "";
  /** What `result` was scanned from. */
  let scannedDevice: any;
  let scannedWallets: string[] = [];
  /** Passphrase setting of the device when `result` was scanned. */
  let scannedWithPassphrase: boolean | undefined;
  let busy = false;
  let scanning = false;
  let cancelRequested = false;
  /** Keys shown by the current list filter, and the page being shown. */
  let visible = new Uint32Array(0);
  let page = 0;

  const balancesPanel = createBalancesPanel();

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
    $settings.add($fileInput).prop("disabled", value);
    $cancel.toggle(withProgress);
    $progress.toggle(withProgress);
  }

  function setProgress(fraction: number, text: string): void {
    $progressFill.css("width", `${Math.max(0, Math.min(1, fraction)) * 100}%`);
    $progressText.text(text);
  }

  /** How results name the wallet they came from. */
  function ownerName(): string {
    if (scannedDevice) return "this KeepKey";
    return scannedWallets.length > 1 ? "the wallets in this file" : "this wallet";
  }

  /** The wallet's name, when there is more than one to tell apart. */
  function walletOf(scanned: finder.ScanResult, k: number): string {
    return scannedWallets.length > 1 ? finder.keySource(scanned, k) || "" : "";
  }

  function clearResults(): void {
    result = undefined;
    checks = [];
    visible = new Uint32Array(0);
    $results.hide();
    $verdicts.empty();
    $coverage.empty();
    $tableBody.empty();
    balancesPanel.clear();
  }

  /*
   * ── Step 1: the wallet ──────────────────────────────────────────────────────────────────────────────────────────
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
    if (file && accounts > file.accounts) {
      problems.push(
        `The public-keys file was prepared for ${plural(file.accounts, "account")}. Lower Accounts to ${
          file.accounts
        } or less, or make a new file on the recovery-phrase page.`
      );
    }
    if (problems.length) return { templates, problems };

    const range = { accounts, addresses };
    const keys = finder.countKeys(templates, range) * (file ? file.wallets.length : 1);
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
    const wallets = file ? file.wallets.length : 1;
    const keys = plan.keys * wallets;
    const seconds = keys / 2500 + (file ? 0 : plan.deviceCalls * 0.1);
    $plan.append(
      el(
        "div",
        undefined,
        `This scan covers the first ${plural(range.accounts, "account")} and the first ${plural(
          range.addresses,
          "address",
          "addresses"
        )} in each, on ${plural(templates.length, "path pattern")}${
          wallets > 1 ? `, for each of the ${wallets} wallets in the file` : ""
        }: ${count(keys)} keys, checked in six address formats (${count(keys * 6)} addresses). ${
          file ? "No device is needed" : `The KeepKey answers ${plural(plan.deviceCalls, "request")}`
        }; expect ${duration(seconds)}.`
      )
    );
  }

  function renderFileStatus(problem?: string): void {
    $fileStatus.empty();
    if (problem) {
      $fileStatus.append(el("div", "finder-bad", problem));
      return;
    }
    if (!file) return;
    const wallets = file.wallets.map((w) => w.label).join(", ");
    $fileStatus.append(
      el(
        "div",
        "finder-ok",
        `Loaded ${fileName}: ${plural(file.wallets.length, "wallet")} (${wallets}), prepared for ${plural(
          file.accounts,
          "account"
        )}. Scans will use this file, not a KeepKey.`
      )
    );
    const remove = el("button", "button-outline", "Remove the file").css("margin", "0.8em 0 0 0");
    remove.on("click", () => {
      if (busy) return;
      file = undefined;
      fileName = "";
      $fileInput.val("");
      clearResults();
      renderFileStatus();
      renderPlan();
    });
    $fileStatus.append(remove);
  }

  async function loadFile(input: HTMLInputElement): Promise<void> {
    const chosen = input.files && input.files[0];
    if (!chosen || busy) return;
    showError("");
    clearResults();
    try {
      file = phrase.parsePublicKeysFile(await chosen.text());
      fileName = chosen.name;
      renderFileStatus();
    } catch (e) {
      file = undefined;
      fileName = "";
      renderFileStatus(finder.describeError(e));
    }
    renderPlan();
  }

  /** The wallets a scan would read right now, or a sentence saying what is missing. */
  function currentSources(): Source[] | string {
    if (file) return file.wallets.map((w) => ({ label: w.label, keys: phrase.fileKeySource(w) }));
    const wallet = host.getWallet();
    if (!wallet) return "Load your public-keys file first (step 1). Make it on the offline recovery-phrase page.";
    return [{ keys: wallet, device: wallet }];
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
      const wallet = walletOf(scanned, k);
      $tableBody.append(
        el("tr").append(
          el("td", undefined, count(n + 1)),
          el("td").append(
            el("div", "finder-address", finder.pathToString(finder.keyPath(scanned, k))),
            el("div", "finder-position", (wallet ? `${wallet}: ` : "") + finder.keyPosition(scanned, k))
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
    const several = scannedWallets.length > 1;
    result.runs.forEach((run, n) =>
      option(
        `pattern:${n}`,
        `${several && run.source ? `${run.source}: ` : ""}${run.template.pattern}  ${run.template.label}`
      )
    );
    if (previous && $view.find(`option[value="${previous}"]`).length) $view.val(previous);
  }

  /*
   * ── Results: what was checked ───────────────────────────────────────────────────────────────────────────────────
   */

  function renderCoverage(): void {
    if (!result) return;
    const scanned = result;
    const several = scannedWallets.length > 1;
    $coverage.empty();

    if (scannedDevice) {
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
    } else {
      $coverage.append(
        el(
          "p",
          undefined,
          `Computed from the public-keys file ${fileName}. It holds ${
            several ? `${scannedWallets.length} wallets (${scannedWallets.join(", ")})` : "one wallet"
          }. No device was involved.`
        )
      );
    }

    const failed = scanned.runs.filter((r) => r.error);
    let coveredText = `Covered: ${count(scanned.count)} keys, each in six address formats (${count(
      scanned.count * 6
    )} addresses). First ${plural(scanned.range.accounts, "account")}, first ${plural(
      scanned.range.addresses,
      "address",
      "addresses"
    )} in each, receiving and change, on ${plural(
      new Set(scanned.runs.filter((r) => !r.error).map((r) => r.template.pattern)).size,
      "path pattern"
    )}${several ? `, in each of the ${scannedWallets.length} wallets` : ""}.`;
    if (scannedDevice && scannedWithPassphrase === true) {
      coveredText += " Passphrase protection was ON: this is the wallet for the passphrase typed for this scan.";
    } else if (scannedDevice && scannedWithPassphrase === false) {
      coveredText += " Passphrase protection was OFF: this is the wallet without a passphrase.";
    }
    $coverage.append(el("p", undefined, coveredText));
    if (failed.length) {
      const warn = el("div", "finder-error");
      warn.append(
        el(
          "div",
          undefined,
          scannedDevice
            ? `The KeepKey refused ${plural(failed.length, "path pattern")}, so they are NOT covered:`
            : `${plural(failed.length, "path pattern")} could not be read in full, so they are NOT fully covered:`
        )
      );
      for (const run of failed) {
        warn.append(
          el(
            "div",
            "finder-address",
            `${several && run.source ? `${run.source}: ` : ""}${run.template.pattern}: ${run.error} (${count(
              run.scanned
            )} of ${count(run.planned)} keys read)`
          )
        );
      }
      if (!scannedDevice && failed.some((run) => /not in the public-keys file/.test(run.error || ""))) {
        warn.append(
          el(
            "div",
            undefined,
            "The public-keys file is older or smaller than this scan needs. Make it again on the recovery-phrase page (a new file includes Tron accounts up to 999), then load the new file."
          ).css("margin-top", "0.6em")
        );
      }
      $coverage.append(warn);
    }

    const details = el("details");
    details.append(el("summary", undefined, "Path patterns that were scanned"));
    const table = el("table", "finder-table");
    const heading = el("tr");
    if (several) heading.append(el("th", undefined, "Wallet"));
    heading.append(
      el("th", undefined, "Pattern"),
      el("th", undefined, "Used by"),
      el("th", undefined, "Keys"),
      el("th", undefined, "Status")
    );
    table.append(el("thead").append(heading));
    const body = el("tbody");
    for (const run of scanned.runs) {
      const row = el("tr");
      if (several) row.append(el("td", undefined, run.source || ""));
      row.append(
        el("td", "finder-address", run.template.pattern),
        el("td", undefined, run.template.label + (run.template.standard ? "" : " (unusual)")),
        el("td", undefined, count(run.scanned)),
        el("td", undefined, run.error ? `${scannedDevice ? "Refused" : "Incomplete"}: ${run.error}` : "Scanned")
      );
      body.append(row);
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
    limits.append(el("div", undefined, "What no scan can cover:"));
    limits.append(
      el("ul").append(
        el(
          "li",
          undefined,
          scannedDevice
            ? "wallets behind a passphrase other than the one in use during the scan;"
            : "wallets behind a passphrase other than the password typed when the file was made;"
        ),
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
    const wallet = walletOf(scanned, match.key);
    const card = el("div", "finder-verdict found");
    card.append(el("div", "finder-verdict-title", `FOUND: belongs to ${wallet ? "this wallet" : ownerName()}`));
    card.append(el("div", "finder-address", match.target.input));
    card.append(el("div", undefined, match.target.description));
    if (wallet) card.append(el("div", undefined, `Wallet: ${wallet}.`));
    card.append(
      el("div", undefined, `Path ${finder.pathToString(path)} (${finder.keyPosition(scanned, match.key)}). ${t.label}.`)
    );
    if (match.format && match.format !== t.format) {
      card.append(
        el(
          "div",
          "finder-warning",
          `Unusual: the usual format on this path is ${finder.FORMAT_LABEL[t.format]}, and this address is the ${
            finder.FORMAT_LABEL[match.format]
          } form of the same key. Ordinary wallet apps will not show it, although the wallet holds its key.`
        )
      );
    } else if (!match.format) {
      card.append(
        el(
          "div",
          "finder-warning",
          "This is another blockchain's address for a key this wallet holds. The Bitcoin, Ethereum and Tron forms of the same key are in the list below."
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
    const device = scannedDevice;
    if (format && device) {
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
          const shown = await finder.deviceAddress(device, path, format, true);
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
    $verdicts.append(
      el(
        "div",
        "finder-headline",
        verdictHeadline(
          found.length,
          searchable.length,
          ownerName(),
          scannedDevice ? "on this KeepKey" : `in ${ownerName()}`
        )
      )
    );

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
      let passphraseReason = "it belongs to a passphrase wallet (see the note in step 1);";
      if (!scannedDevice) {
        passphraseReason = "it belongs to the same phrase with a different password than the one typed for the file;";
      } else if (scannedWithPassphrase) {
        passphraseReason = "it belongs to a different passphrase than the one you typed for this scan;";
      }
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
          el("li", undefined, passphraseReason),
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
      const pieces = [finder.csvHeader(scanned, kind === "all") + "\r\n"];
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
      link.download = `${scannedDevice ? "keepkey" : "wallet"}-addresses-${
        kind === "standard" ? "standard" : "all-formats"
      }-${stamp}.csv`;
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

  async function runScan(): Promise<void> {
    if (busy) return;
    showError("");
    const sources = currentSources();
    if (typeof sources === "string") {
      showError(sources);
      return;
    }
    const { templates, range, problems } = readSettings();
    if (!range) {
      showError(problems.join(" "));
      return;
    }

    // Results on screen must always belong to the latest scan of the current wallet.
    clearResults();
    cancelRequested = false;
    setBusy(true);
    const device = sources[0].device;
    setProgress(
      0,
      device ? "Waiting for the KeepKey. If it asks for your PIN or passphrase, enter it." : "Reading the public keys."
    );
    const started = Date.now();
    const total = finder.countKeys(templates, range) * sources.length;
    scanning = !!device;
    try {
      const parts: finder.ScanResult[] = [];
      let before = 0;
      for (const source of sources) {
        const offset = before;
        const part = await finder.scan({
          device: source.keys,
          templates,
          range,
          source: source.label,
          shouldCancel: () => cancelRequested,
          onProgress: (p) => {
            const done = offset + p.done;
            const elapsed = (Date.now() - started) / 1000;
            // An estimate from the first moments is wild, so none is shown until there is something to go on.
            const settled = elapsed > 3 && done > total / 200;
            const left = settled
              ? `${duration((elapsed / done) * (total - done))} left`
              : "working out how long it will take";
            const where = `${source.label && sources.length > 1 ? `${source.label}, ` : ""}${p.template.pattern}`;
            setProgress(
              done / total,
              `${count(done)} of ${count(total)} keys (${Math.floor((done / total) * 100)}%), ${left}. Now on ${where}.`
            );
          },
        });
        parts.push(part);
        before += finder.countKeys(templates, range);
      }
      let crossChecks: finder.CrossCheck[] = [];
      if (device) {
        setProgress(1, "Asking the KeepKey itself for a sample of addresses, to check the list against it.");
        crossChecks = await finder.crossCheck(device, parts[0]);
      }
      scanning = false;
      result = finder.mergeResults(parts);
      checks = crossChecks;
      scannedDevice = device;
      scannedWallets = sources.map((s) => s.label || "");
      scannedWithPassphrase = device && features ? !!features.passphraseProtection : undefined;
      renderCoverage();
      renderViewOptions();
      applyFilter();
      balancesPanel.show(result, scannedWallets.length > 1);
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

  $fileInput.on("change", function () {
    void loadFile(this as HTMLInputElement);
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
    const wallet = file ? undefined : host.getWallet();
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
