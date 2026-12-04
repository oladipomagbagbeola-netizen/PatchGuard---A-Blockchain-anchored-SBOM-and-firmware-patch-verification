/* End-to-end test of the web app against a local Anvil chain.
 * MetaMask is replaced by a tiny EIP-1193 shim that forwards to Anvil's unlocked accounts,
 * so the real UI code (ethers.js, hashing, Merkle proofs, EIP-712 signing) runs unchanged.
 *
 * Prerequisites:  anvil  +  forge script script/Deploy.s.sol ... --broadcast  +  python3 -m http.server 8000
 * Run:            node e2e/e2e.js          (needs `npm i playwright` once)
 */
const { chromium } = require("playwright");
const path = require("path");
const assert = require("assert");

const BASE = process.env.BASE || "http://127.0.0.1:8000/frontend/index.html";
const RPC = process.env.RPC || "http://127.0.0.1:8545";
const SHOTS = path.join(__dirname, "..", "docs", "screenshots");
const SAMPLES = path.join(__dirname, "..", "samples");

const SHIM = (idx, rpc) => `
(() => {
  const IDX = ${idx}, RPC = ${JSON.stringify(rpc)};
  let id = 1;
  const rpc = async (method, params = []) => {
    const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: id++, method, params }) });
    const j = await r.json();
    if (j.error) { const e = new Error(j.error.message); e.code = j.error.code; e.data = j.error.data; throw e; }
    return j.result;
  };
  window.ethereum = { isMetaMask: true, on() {}, removeListener() {},
    async request({ method, params }) {
      if (method === "eth_requestAccounts" || method === "eth_accounts") return [(await rpc("eth_accounts"))[IDX]];
      return rpc(method, params);
    } };
})();`;

let browser, passed = 0;
const step = async (name, fn) => { await fn(); passed++; console.log("  ✔", name); };

async function openAs(idx, { dialogReply } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1180, height: 900 }, deviceScaleFactor: 2 });
  await ctx.addInitScript(SHIM(idx, RPC));
  const page = await ctx.newPage();
  page.on("pageerror", (e) => { throw e; });
  if (dialogReply !== undefined) page.on("dialog", (d) => d.accept(dialogReply));
  await page.goto(BASE);
  await page.waitForFunction(() => document.querySelector("#vVendor")?.options.length > 0, null, { timeout: 15000 });
  return page;
}
const tab = (p, name) => p.click(`.tabs button[data-tab=${name}]`);
const waitLog = (p, text) => p.waitForFunction((t) => [...document.querySelectorAll("#log li")].some((li) => li.textContent.includes(t)), text, { timeout: 20000 });
const waitText = (p, sel, re) => p.waitForFunction(([s, r]) => new RegExp(r, "s").test(document.querySelector(s).textContent), [sel, re.source], { timeout: 20000 });
const shot = (p, name) => p.screenshot({ path: path.join(SHOTS, name), fullPage: true });

(async () => {
  browser = await chromium.launch();
  console.log("E2E:");

  await step("visitor sees registered vendors and an empty registry", async () => {
    const p = await openAs(5);
    assert.deepStrictEqual(await p.$$eval("#vVendor option", (o) => o.map((x) => x.textContent)), ["Acme IoT (#1)", "Globex Automotive (#2)"]);
    await tab(p, "registry");
    assert(await p.isVisible("#rEmpty"));
    await p.context().close();
  });

  await step("unknown release is reported as not found", async () => {
    const p = await openAs(5);
    await p.click("#vSampleGood"); await p.waitForFunction(() => document.querySelector("#vFile").files.length);
    await p.click("#vRun");
    await p.waitForSelector("#vResult .verdict.warn");
    assert.match(await p.textContent("#vResult"), /Not found/);
    await p.context().close();
  });

  await step("vendor publishes a release directly (hashes computed in browser)", async () => {
    const p = await openAs(1);
    assert.match(await p.textContent("#roleBadge"), /Vendor #1/);
    await tab(p, "publish");
    await p.click("#pSample");
    await p.waitForSelector("#pHashes dd");
    const dd = await p.$$eval("#pHashes dd", (d) => d.map((x) => x.textContent));
    assert.strictEqual(dd[0], "0x41a9b2fc03edf6665263613c3e5cc55fa51b4b4bf60ccf2bb23b2095caa5470f"); // matches `sha256sum` of the sample
    assert.strictEqual(dd[3], "6");
    await shot(p, "publish.png");
    await p.click("#pDirect");
    await waitLog(p, "confirmed in block");
    await tab(p, "registry");
    await p.waitForSelector("#rTable tbody tr");
    assert.match(await p.textContent("#rTable tbody"), /acme-router.*1\.0\.0.*Active/s);
    await shot(p, "registry.png");
    await p.context().close();
  });

  await step("authentic firmware verifies; tampered firmware is blocked", async () => {
    const p = await openAs(5);
    await p.click("#vSampleGood"); await p.waitForFunction(() => document.querySelector("#vFile").files.length);
    await p.click("#vRun"); await p.waitForSelector("#vResult .verdict.ok");
    assert.match(await p.textContent("#vResult"), /Authentic/);
    await shot(p, "verify-authentic.png");
    await p.click("#vSampleBad"); await p.waitForTimeout(300);
    await p.click("#vRun"); await p.waitForSelector("#vResult .verdict.bad");
    assert.match(await p.textContent("#vResult"), /Tampered or wrong file/);
    await shot(p, "verify-tampered.png");
    await p.click("#vByHash");
    await p.waitForFunction(() => /Unknown file/.test(document.querySelector("#vResult").textContent));
    await p.context().close();
  });

  await step("SBOM matches on-chain record; Merkle proofs accept real and reject absent components", async () => {
    const p = await openAs(5);
    await p.click("#sSample");
    await p.waitForSelector("#sResult .verdict.ok");
    assert.match(await p.textContent("#sResult"), /SBOM matches the on-chain record/);
    await p.fill("#sSearch", "log4j");
    await p.click("#sTable tbody tr button");
    await p.waitForSelector("#sTable .tag.ok");
    assert.match(await p.textContent("#sTable"), /in release/);
    await p.fill("#sSearch", "");
    assert.strictEqual(await p.$$eval("#sTable tbody tr", (r) => r.length), 6);
    // prove every component (different tree positions / proof lengths)
    for (const b of await p.$$("#sTable tbody tr button")) await b.click();
    await p.waitForFunction(() => document.querySelectorAll("#sTable .tag.ok").length === 6);
    await shot(p, "verify-sbom.png");
    await p.context().close();
  });

  await step("a tampered SBOM is rejected", async () => {
    const p = await openAs(5);
    const bad = await p.evaluate(async () => (await (await fetch("../samples/router_sbom_1.0.0.cdx.json")).text()).replace("log4j-core", "log4j-coreX"));
    await p.setInputFiles("#sFile", { name: "evil.json", mimeType: "application/json", buffer: Buffer.from(bad) });
    await p.waitForSelector("#sResult .verdict.bad");
    assert.match(await p.textContent("#sResult"), /does not match/);
    await p.context().close();
  });

  await step("attacker (non-vendor) cannot publish", async () => {
    const p = await openAs(7);
    await tab(p, "publish"); await p.click("#pSample"); await p.waitForSelector("#pHashes dd");
    await p.click("#pDirect");
    await waitLog(p, "NotRegisteredVendor");
    await p.context().close();
  });

  await step("vendor revokes a vulnerable release; verification then fails", async () => {
    const p = await openAs(1, { dialogReply: "CVE-2026-1234 (log4j 2.14.1)" });
    await tab(p, "registry");
    await p.click("#rTable tbody button.danger");
    await waitLog(p, "confirmed in block");
    await waitText(p, "#rTable tbody", /Revoked.*CVE-2026-1234/);
    await p.context().close();
    const v = await openAs(5);
    await v.click("#vSampleGood"); await v.waitForFunction(() => document.querySelector("#vFile").files.length);
    await v.click("#vRun"); await v.waitForSelector("#vResult .verdict.bad");
    assert.match(await v.textContent("#vResult"), /Revoked release/);
    await v.context().close();
  });

  let pkg;
  await step("vendor signs a release offline (EIP-712); a relayer submits it", async () => {
    const p = await openAs(1);
    await tab(p, "publish");
    await p.fill("#pVersion", "1.1.0");
    await p.setInputFiles("#pFw", path.join(SAMPLES, "router_firmware_1.1.0.bin"));
    await p.setInputFiles("#pSbom", path.join(SAMPLES, "router_sbom_1.1.0.cdx.json"));
    await p.waitForSelector("#pHashes dd");
    await p.click("#pSign");
    await p.waitForFunction(() => document.querySelector("#pPackage").value.includes("signature"));
    pkg = await p.inputValue("#pPackage");
    assert.match(JSON.parse(pkg).signature, /^0x[0-9a-f]{130}$/);
    await p.context().close();

    const relayer = await openAs(6);
    await tab(relayer, "publish");
    await relayer.fill("#pPackage", pkg);
    await relayer.click("#pSubmit");
    await waitLog(relayer, "confirmed in block");
    await tab(relayer, "registry");
    await waitText(relayer, "#rTable tbody", /1\.1\.0.*Active/);
    // replaying the same package must fail (nonce consumed)
    await tab(relayer, "publish");
    await relayer.click("#pSubmit");
    await waitLog(relayer, "InvalidSignature");
    await relayer.context().close();
  });

  await step("tampering with a signed package is rejected", async () => {
    const evil = JSON.parse(pkg);
    evil.release.version = "1.1.1";
    const p = await openAs(6);
    await tab(p, "publish");
    await p.fill("#pPackage", JSON.stringify(evil));
    await p.click("#pSubmit");
    await waitLog(p, "InvalidSignature");
    await p.context().close();
  });

  await step("on-chain strings are rendered as text (no stored XSS)", async () => {
    const p = await openAs(2);
    await tab(p, "publish");
    await p.fill("#pProduct", '<img src=x onerror="window.__xss=1">');
    await p.fill("#pVersion", "9.9.9");
    await p.click("#pSample"); await p.waitForSelector("#pHashes dd");
    await p.click("#pDirect"); await waitLog(p, "confirmed in block");
    await tab(p, "registry");
    await p.waitForSelector("#rTable tbody tr");
    await p.waitForTimeout(300);
    assert.strictEqual(await p.evaluate(() => window.__xss), undefined);
    assert.match(await p.textContent("#rTable tbody"), /<img src=x/);
    await p.context().close();
  });

  await step("owner registers a vendor; non-owner cannot", async () => {
    const o = await openAs(0);
    assert.match(await o.textContent("#roleBadge"), /Registry owner/);
    await tab(o, "admin");
    await o.fill("#aAddr", "0x90F79bf6EB2c4f870365E785982E1f101E93b906");
    await o.fill("#aName", "Initech Devices");
    await o.click("#aRegister");
    await waitLog(o, "confirmed in block");
    await waitText(o, "#aTable tbody", /Initech Devices/);
    await shot(o, "admin.png");
    await o.context().close();

    const x = await openAs(5);
    await tab(x, "admin");
    await x.fill("#aAddr", "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65");
    await x.fill("#aName", "Evil Corp");
    await x.click("#aRegister");
    await waitLog(x, "OwnableUnauthorizedAccount");
    await x.context().close();
  });

  await step("owner suspends a vendor; its firmware no longer verifies", async () => {
    const o = await openAs(0);
    await tab(o, "admin");
    await o.click("#aTable tbody tr:first-child button");
    await waitLog(o, "confirmed in block");
    await o.context().close();
    const v = await openAs(5);
    await v.fill("#vVersion", "1.1.0");
    await v.setInputFiles("#vFile", path.join(SAMPLES, "router_firmware_1.1.0.bin"));
    await v.click("#vRun"); await v.waitForSelector("#vResult .verdict.bad");
    assert.match(await v.textContent("#vResult"), /Vendor suspended/);
    await v.context().close();
  });

  await browser.close();
  console.log(`\n${passed} E2E steps passed`);
})().catch(async (e) => { console.error("\nE2E FAILED:", e); if (browser) await browser.close(); process.exit(1); });
