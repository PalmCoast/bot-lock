import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { canCheckout, checkoutUrl, invalidDomains, money, parseDomains, priceLabel } from "./fees.js";
import { applyStripePrice, resolveFees } from "../../netlify/functions/pq-fees.mjs";

const catalog = JSON.parse(readFileSync(new URL("./fees.json", import.meta.url), "utf8"));
const byId = Object.fromEntries(catalog.offers.map((offer) => [offer.id, offer]));

const expected = {
  "pq-snapshot": 14900,
  "pq-plan": 150000,
  "pq-monitor": 14900,
  "pq-review": 250000,
  "pq-addon": 75000,
};

test("catalog matches the live Stripe prices read on 2026-12-04", () => {
  assert.equal(catalog.livemode, true);
  assert.equal(catalog.account, "acct_1SqPSHFJWYd4pYux");
  for (const [id, cents] of Object.entries(expected)) {
    assert.equal(byId[id].unitAmount, cents);
    assert.equal(byId[id].currency, "usd");
    assert.equal(byId[id].checkout, "stripe");
    assert.match(byId[id].paymentLink, /^https:\/\/buy\.stripe\.com\//);
    assert.match(byId[id].stripePriceId, /^price_/);
  }
  assert.equal(byId["pq-monitor"].interval, "month");
  assert.equal(byId["pq-snapshot"].interval, null);
  assert.equal(byId["pq-remediation"].stripePriceId, null);
  assert.equal(byId["pq-remediation"].paymentLink, null);
  assert.equal(byId["pq-remediation"].publishedFromAmount, 400000);
});

test("labels use the Stripe amount, not a second price list", () => {
  assert.equal(priceLabel(byId["pq-snapshot"]), "$149.00 one time");
  assert.equal(priceLabel(byId["pq-plan"]), "$1,500.00 one time");
  assert.equal(priceLabel(byId["pq-monitor"]), "$149.00/mo");
  assert.equal(priceLabel(byId["pq-review"]), "$2,500.00 one time");
  assert.equal(priceLabel(byId["pq-addon"]), "$750.00 one time");
  assert.equal(priceLabel(byId["pq-remediation"]), "From $4,000.00 on a call");
  assert.equal(money(14900), "$149.00");
});

test("checkout stays closed until domains are real and authorized", () => {
  const offer = byId["pq-snapshot"];
  const domains = parseDomains(" https://Example.com/path, example.com\nbad_domain other.io ");
  assert.deepEqual(domains, ["example.com", "bad_domain", "other.io"]);
  assert.deepEqual(invalidDomains(domains), ["bad_domain"]);
  assert.equal(canCheckout(offer, { domains: ["example.com"], authorized: false }), false);
  assert.equal(canCheckout(offer, { domains: ["bad_domain"], authorized: true }), false);
  assert.equal(canCheckout(offer, { domains: [], authorized: true }), false);
  assert.equal(canCheckout(offer, { domains: ["example.com"], authorized: true }), true);
  assert.equal(canCheckout(byId["pq-remediation"], { domains: ["example.com"], authorized: true }), false);
});

test("checkout url keeps the Stripe payment link and tags the Bot Lock app", () => {
  const url = new URL(checkoutUrl(byId["pq-plan"]));
  assert.equal(url.origin + url.pathname, byId["pq-plan"].paymentLink);
  assert.equal(url.searchParams.get("client_reference_id"), "botlock_pq-plan");
});

test("a live Stripe price replaces the catalog amount", async () => {
  const calls = [];
  const body = await resolveFees({
    secret: "sk_test_example",
    catalogData: catalog,
    fetchImpl: async (url) => {
      calls.push(url);
      const id = url.split("/").pop();
      const offer = catalog.offers.find((item) => item.stripePriceId === id);
      return {
        ok: true,
        json: async () => ({
          id,
          unit_amount: offer.unitAmount + 50,
          currency: "usd",
          recurring: offer.interval ? { interval: offer.interval } : null,
          product: offer.stripeProductId,
          livemode: false,
        }),
      };
    },
  });
  assert.equal(body.source, "stripe");
  assert.equal(calls.length, 5);
  assert.equal(body.offers.find((offer) => offer.id === "pq-snapshot").unitAmount, 14950);
  assert.equal(body.offers.find((offer) => offer.id === "pq-remediation").unitAmount, null);
  assert.equal(body.offers.find((offer) => offer.id === "pq-monitor").interval, "month");
});

test("without a secret the function returns the checked-in catalog", async () => {
  const body = await resolveFees({ secret: "", fetchImpl: async () => { throw new Error("should not fetch"); }, catalogData: catalog });
  assert.equal(body.source, "catalog");
  assert.equal(body.offers.find((offer) => offer.id === "pq-addon").unitAmount, 75000);
});

test("applyStripePrice keeps the offer copy and takes the amount from Stripe", () => {
  const next = applyStripePrice(byId["pq-monitor"], {
    unit_amount: 14900,
    currency: "usd",
    recurring: { interval: "month" },
    product: "prod_VkDsPKGjFUaWcW",
    livemode: true,
  });
  assert.equal(next.name, "Readiness Monitoring");
  assert.equal(next.unitAmount, 14900);
  assert.equal(next.interval, "month");
});
