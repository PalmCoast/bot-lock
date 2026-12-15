const DOMAIN = /^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function money(unitAmount, currency = "usd") {
  if (unitAmount == null) return null;
  return new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: currency.toUpperCase(),
  }).format(unitAmount / 100);
}

export function priceLabel(offer) {
  if (!offer || offer.checkout === "call" || offer.unitAmount == null) {
    const from = offer?.publishedFromAmount;
    return from == null ? "Scoped on a call" : `From ${money(from, offer.currency)} on a call`;
  }
  const base = money(offer.unitAmount, offer.currency);
  if (offer.interval === "month") return `${base}/mo`;
  if (offer.interval) return `${base}/${offer.interval}`;
  return `${base} one time`;
}

export function parseDomains(text) {
  const seen = new Set();
  const domains = [];
  for (const raw of String(text || "").split(/[\s,;]+/)) {
    const domain = raw
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .replace(/\/.*$/, "")
      .replace(/\.$/, "");
    if (!domain || seen.has(domain)) continue;
    seen.add(domain);
    domains.push(domain);
  }
  return domains;
}

export function invalidDomains(domains) {
  return domains.filter((domain) => !DOMAIN.test(domain));
}

export function canCheckout(offer, { domains, authorized }) {
  if (!offer || offer.checkout !== "stripe" || !offer.paymentLink || offer.unitAmount == null) return false;
  if (!authorized) return false;
  if (!domains.length || invalidDomains(domains).length) return false;
  return true;
}

export function checkoutUrl(offer) {
  if (!offer?.paymentLink) return null;
  const url = new URL(offer.paymentLink);
  url.searchParams.set("client_reference_id", `botlock_${offer.id}`);
  return url.toString();
}

export function feeRows(offer) {
  const rows = [
    ["Stripe product", offer.stripeProductId || "None on the account"],
    ["Stripe price", offer.stripePriceId || "None on the account"],
    ["Customer pays", priceLabel(offer)],
    ["Charge", offer.checkout === "stripe" ? (offer.interval ? "Recurring" : "One time") : "No Stripe charge"],
  ];
  if (offer.audience) rows.push(["Who it's for", offer.audience]);
  return rows;
}
