import { canCheckout, checkoutUrl, feeRows, invalidDomains, parseDomains, priceLabel } from "./fees.js";

const list = document.querySelector("#offers");
const source = document.querySelector("#source");
const sheet = document.querySelector("#sheet");
const form = document.querySelector("#checkout-form");
const domainsInput = document.querySelector("#domains");
const authorizeInput = document.querySelector("#authorize");
const pay = document.querySelector("#pay");
const block = document.querySelector("#block");
const call = document.querySelector("#call");

let catalog = null;
let selected = null;

function offerFromHash() {
  const query = new URLSearchParams(location.search).get("offer");
  const hash = location.hash.replace("#", "");
  return query || hash || "";
}

function renderList() {
  list.replaceChildren();
  for (const offer of catalog.offers) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "offer";
    button.dataset.offer = offer.id;
    button.setAttribute("aria-pressed", offer.id === selected?.id ? "true" : "false");
    if (offer.id === selected?.id) button.classList.add("on");
    const name = document.createElement("span");
    name.className = "offer-name";
    name.textContent = offer.name;
    const price = document.createElement("span");
    price.className = "offer-price";
    price.textContent = priceLabel(offer);
    const meta = document.createElement("span");
    meta.className = "offer-meta";
    meta.textContent = offer.checkout === "stripe" ? offer.stripePriceId : "No Stripe price";
    button.append(name, price, meta);
    button.addEventListener("click", () => select(offer.id));
    list.append(button);
  }
}

function select(id) {
  selected = catalog.offers.find((offer) => offer.id === id) || null;
  if (!selected) return;
  history.replaceState(null, "", `?offer=${selected.id}`);
  document.querySelector("#sheet-kicker").textContent = selected.sku;
  document.querySelector("#sheet-title").textContent = selected.name;
  document.querySelector("#sheet-summary").textContent = selected.summary;
  const includes = document.querySelector("#includes");
  includes.replaceChildren();
  for (const item of selected.includes) {
    const li = document.createElement("li");
    li.textContent = item;
    includes.append(li);
  }
  const rows = document.querySelector("#fee-rows");
  rows.replaceChildren();
  for (const [label, value] of feeRows(selected)) {
    const row = document.createElement("div");
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = value;
    row.append(dt, dd);
    rows.append(row);
  }
  const stripeCheckout = selected.checkout === "stripe";
  form.hidden = !stripeCheckout;
  call.hidden = stripeCheckout;
  if (!stripeCheckout) {
    call.href = selected.calendly;
    call.textContent = "Book the scoping call";
  }
  sheet.hidden = false;
  renderList();
  refreshPay();
}

function refreshPay() {
  if (!selected || selected.checkout !== "stripe") return;
  const domains = parseDomains(domainsInput.value);
  const bad = invalidDomains(domains);
  const ready = canCheckout(selected, { domains, authorized: authorizeInput.checked });
  pay.disabled = !ready;
  pay.textContent = ready ? `Open Stripe checkout · ${priceLabel(selected)}` : `Stripe checkout · ${priceLabel(selected)}`;
  if (!domains.length) block.textContent = "List at least one domain you own or are authorized to test.";
  else if (bad.length) block.textContent = `These are not domain names: ${bad.join(", ")}.`;
  else if (!authorizeInput.checked) block.textContent = "Confirm you own the domains or are authorized to test them.";
  else block.textContent = "Checkout opens the live Stripe payment link. Paying charges the card for the amount above.";
}

function fireBuyClick(product, price) {
  try {
    if (!window.posthog || !posthog.capture) return;
    const q = new URLSearchParams(location.search);
    posthog.capture("buy_click", {
      product,
      price,
      page: location.pathname,
      utm_source: q.get("utm_source") || "",
      utm_medium: q.get("utm_medium") || "",
      utm_campaign: q.get("utm_campaign") || "",
    }, { send_instantly: true, transport: "sendBeacon" });
  } catch {}
}

call.addEventListener("click", () => {
  fireBuyClick(selected?.id || "pq-remediation", 0);
});

form.addEventListener("input", refreshPay);
form.addEventListener("submit", (event) => {
  event.preventDefault();
  const domains = parseDomains(domainsInput.value);
  if (!canCheckout(selected, { domains, authorized: authorizeInput.checked })) return;
  const url = checkoutUrl(selected);
  pay.dataset.checkoutUrl = url;
  fireBuyClick(selected.id, selected.unitAmount != null ? selected.unitAmount / 100 : 0);
  window.location.assign(url);
});

async function loadFees() {
  try {
    const response = await fetch("/api/pq-fees", { headers: { accept: "application/json" } });
    if (!response.ok) throw new Error(String(response.status));
    const body = await response.json();
    if (!Array.isArray(body.offers)) throw new Error("missing offers");
    return body;
  } catch {
    const response = await fetch("/pq/fees.json");
    const body = await response.json();
    return { ...body, source: body.source || "catalog" };
  }
}

const loaded = await loadFees();
catalog = loaded;
const when = loaded.verifiedAt ? ` · verified ${loaded.verifiedAt}` : "";
const where = loaded.source === "stripe" ? "Refreshed from Stripe" : "Checked-in Stripe prices";
source.textContent = `${where}${when}. ${loaded.accountName || "Stripe"} · ${loaded.livemode ? "live mode" : "test mode"}.`;
renderList();
const initial = offerFromHash();
if (initial && catalog.offers.some((offer) => offer.id === initial)) select(initial);
