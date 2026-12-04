// app.js – PatchGuard front-end
// Hashes files with SHA-256 in the browser and talks to the PatchRegistry
// smart contract with ethers.js (either a local Anvil node or MetaMask).

// ---- Contract interface (ABI) – must match contracts/PatchRegistry.sol ----
const ABI = [
  "function admin() view returns (address)",
  "function authorizedVendors(address) view returns (bool)",
  "function vendorNames(address) view returns (string)",
  "function patches(bytes32) view returns (bytes32 binaryHash, bytes32 sbomHash, address vendor, uint256 timestamp, bool isRevoked, string versionTag)",
  "function authorizeVendor(address _vendor, string _name)",
  "function revokeVendor(address _vendor)",
  "function registerPatch(string _productName, string _versionTag, bytes32 _binaryHash, bytes32 _sbomHash) returns (bytes32)",
  "function revokePatch(bytes32 _releaseId)",
  "function verifyBinaryHash(bytes32 _binaryHash) view returns (bool isAuthentic, bool isRevoked, address vendor, string vendorName, string versionTag, bytes32 sbomHash, uint256 timestamp)",
  "event VendorAuthorized(address indexed vendor, string name)",
  "event VendorRevoked(address indexed vendor)",
  "event PatchRegistered(bytes32 indexed releaseId, address indexed vendor, bytes32 binaryHash, bytes32 sbomHash, string versionTag, uint256 timestamp)",
  "event PatchRevoked(bytes32 indexed releaseId, address indexed vendor, uint256 timestamp)"
];

let provider = null;   // connection to the blockchain
let signer = null;     // the account that signs transactions
let contract = null;   // PatchRegistry contract object
const hashes = {};     // file hashes, e.g. hashes.verify = "0x..."

const $ = (id) => document.getElementById(id);

// ---------------------------------------------------------------- tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(btn.dataset.tab).classList.add("active");
  });
});

// ---------------------------------------------------------- helpers
function show(id, text, ok = true) {
  const el = $(id);
  el.textContent = text;
  el.className = "msg " + (ok ? "ok" : "err");
}

function errorText(err) {
  // Shows the contract's require() message when there is one
  return err?.reason || err?.shortMessage || err?.info?.error?.message || err?.message || String(err);
}

function requireContract() {
  if (!contract) throw new Error("Please connect first (tab 1).");
}

function shortAddr(a) {
  return a.slice(0, 6) + "…" + a.slice(-4);
}

// SHA-256 of a file, as a 0x-prefixed hex string (fits Solidity bytes32)
async function sha256File(file) {
  const buffer = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return "0x" + Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hashInto(file, key, displayId, label) {
  if (!file) return;
  hashes[key] = await sha256File(file);
  $(displayId).textContent = `${label} (${file.name}): ${hashes[key]}`;
}

// ------------------------------------------------------------ connect
$("mode").addEventListener("change", () => {
  $("localBox").classList.toggle("hidden", $("mode").value !== "local");
});

try { $("contractAddress").value = localStorage.getItem("pg_contract") || ""; } catch (e) {}

$("connectBtn").addEventListener("click", async () => {
  try {
    const address = $("contractAddress").value.trim();
    if (!ethers.isAddress(address)) throw new Error("Enter a valid contract address (0x...).");

    if ($("mode").value === "metamask") {
      if (!window.ethereum) throw new Error("MetaMask is not installed in this browser.");
      provider = new ethers.BrowserProvider(window.ethereum);
      await provider.send("eth_requestAccounts", []);
      const s = await provider.getSigner();
      fillAccounts([await s.getAddress()]);
    } else {
      provider = new ethers.JsonRpcProvider($("rpcUrl").value.trim());
      const accounts = await provider.send("eth_accounts", []);
      fillAccounts(accounts);
    }

    if ((await provider.getCode(address)) === "0x") throw new Error("No contract found at this address. Did you deploy it?");
    try { localStorage.setItem("pg_contract", address); } catch (e) {}
    await useAccount();
    const net = await provider.getNetwork();
    show("connectMsg", `Connected to chain ${net.chainId}. Contract: ${address}`);
  } catch (err) {
    show("connectMsg", "Error: " + errorText(err), false);
  }
});

function fillAccounts(list) {
  const sel = $("account");
  sel.innerHTML = "";
  list.forEach((a, i) => {
    const o = document.createElement("option");
    o.value = a;
    o.textContent = `Account ${i}: ${a}`;
    sel.appendChild(o);
  });
  $("accountBox").classList.remove("hidden");
}

$("account").addEventListener("change", useAccount);

async function useAccount() {
  signer = await provider.getSigner($("account").value);
  contract = new ethers.Contract($("contractAddress").value.trim(), ABI, signer);
  const me = await signer.getAddress();
  const admin = await contract.admin();
  const isVendor = await contract.authorizedVendors(me);
  const name = await contract.vendorNames(me);
  let role = "Public user (can only verify)";
  if (me.toLowerCase() === admin.toLowerCase()) role = "Registry admin + vendor";
  else if (isVendor) role = `Authorized vendor (${name})`;
  $("role").textContent = role;
  $("connBadge").textContent = "Connected: " + shortAddr(me);
  $("connBadge").className = "badge on";
}

// -------------------------------------------------------------- verify
const drop = $("verifyDrop");
["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => hashInto(e.dataTransfer.files[0], "verify", "verifyHash", "SHA-256"));
$("verifyFile").addEventListener("change", (e) => hashInto(e.target.files[0], "verify", "verifyHash", "SHA-256"));

$("verifyBtn").addEventListener("click", async () => {
  const box = $("verifyResult");
  try {
    requireContract();
    if (!hashes.verify) throw new Error("Choose a file first.");
    const r = await contract.verifyBinaryHash(hashes.verify);
    const when = r.timestamp > 0n ? new Date(Number(r.timestamp) * 1000).toLocaleString() : "-";
    if (r.isAuthentic) {
      box.className = "result auth";
      box.innerHTML = `<h3>✔ AUTHENTIC – safe to install</h3>
        Vendor: <b>${r.vendorName}</b> <code>${r.vendor}</code><br>
        Version: <b>${r.versionTag}</b><br>
        Published: ${when}<br>
        SBOM hash: <code>${r.sbomHash}</code>`;
    } else if (r.isRevoked) {
      box.className = "result revoked";
      box.innerHTML = `<h3>✖ REVOKED – do NOT install</h3>
        This release (version <b>${r.versionTag}</b> by ${r.vendorName}) was revoked by the vendor. It may be vulnerable or compromised.`;
    } else if (r.vendor !== ethers.ZeroAddress) {
      box.className = "result revoked";
      box.innerHTML = `<h3>✖ UNTRUSTED VENDOR</h3>
        This hash was published by <code>${r.vendor}</code>, but that vendor is no longer authorized.`;
    } else {
      box.className = "result unknown";
      box.innerHTML = `<h3>⚠ NOT FOUND – unverified or tampered file</h3>
        No official release has this hash. The file may have been modified (for example, malware added) or it is not an official release.`;
    }
  } catch (err) {
    box.className = "msg err";
    box.textContent = "Error: " + errorText(err);
  }
});

// ------------------------------------------------------------- publish
$("binFile").addEventListener("change", (e) => hashInto(e.target.files[0], "bin", "binHash", "Binary SHA-256"));
$("sbomFile").addEventListener("change", (e) => hashInto(e.target.files[0], "sbom", "sbomHash", "SBOM SHA-256"));

$("publishBtn").addEventListener("click", async () => {
  try {
    requireContract();
    const product = $("productName").value.trim();
    const version = $("versionTag").value.trim();
    if (!product || !version) throw new Error("Enter the product name and version.");
    if (!hashes.bin || !hashes.sbom) throw new Error("Choose both the firmware file and the SBOM file.");
    show("publishMsg", "Sending transaction… (sign it if MetaMask asks)");
    const tx = await contract.registerPatch(product, version, hashes.bin, hashes.sbom);
    const receipt = await tx.wait();
    const ev = receipt.logs.map((l) => { try { return contract.interface.parseLog(l); } catch { return null; } })
                           .find((x) => x && x.name === "PatchRegistered");
    show("publishMsg", `✔ Published in block ${receipt.blockNumber}\nRelease ID: ${ev ? ev.args.releaseId : "-"}\nTransaction: ${tx.hash}`);
  } catch (err) {
    show("publishMsg", "Error: " + errorText(err), false);
  }
});

// -------------------------------------------------------------- revoke
async function loadMyReleases() {
  requireContract();
  const me = await signer.getAddress();
  const events = await contract.queryFilter(contract.filters.PatchRegistered(null, me), 0);
  const sel = $("myReleases");
  sel.innerHTML = "";
  if (!events.length) {
    sel.innerHTML = '<option value="">No releases published from this account</option>';
    return;
  }
  for (const e of events) {
    const rec = await contract.patches(e.args.releaseId);
    const o = document.createElement("option");
    o.value = e.args.releaseId;
    o.textContent = `${e.args.versionTag}${rec.isRevoked ? " (already revoked)" : ""} – ${e.args.releaseId.slice(0, 18)}…`;
    sel.appendChild(o);
  }
}

$("loadMine").addEventListener("click", async () => {
  try { await loadMyReleases(); show("revokeMsg", "Releases loaded."); }
  catch (err) { show("revokeMsg", "Error: " + errorText(err), false); }
});

$("revokeBtn").addEventListener("click", async () => {
  try {
    requireContract();
    const id = $("myReleases").value;
    if (!id) throw new Error("Choose a release first (click Refresh my releases).");
    const tx = await contract.revokePatch(id);
    await tx.wait();
    show("revokeMsg", `✔ Release revoked.\nTransaction: ${tx.hash}`);
    await loadMyReleases();
  } catch (err) {
    show("revokeMsg", "Error: " + errorText(err), false);
  }
});

// --------------------------------------------------------------- admin
$("authBtn").addEventListener("click", async () => {
  try {
    requireContract();
    const addr = $("vendorAddr").value.trim();
    const name = $("vendorName").value.trim();
    if (!ethers.isAddress(addr)) throw new Error("Enter a valid vendor address.");
    if (!name) throw new Error("Enter the vendor name.");
    const tx = await contract.authorizeVendor(addr, name);
    await tx.wait();
    show("adminMsg", `✔ ${name} (${addr}) is now an authorized vendor.`);
  } catch (err) {
    show("adminMsg", "Error: " + errorText(err), false);
  }
});

$("unauthBtn").addEventListener("click", async () => {
  try {
    requireContract();
    const addr = $("vendorAddr").value.trim();
    if (!ethers.isAddress(addr)) throw new Error("Enter a valid vendor address.");
    const tx = await contract.revokeVendor(addr);
    await tx.wait();
    show("adminMsg", `✔ Vendor ${addr} removed.`);
  } catch (err) {
    show("adminMsg", "Error: " + errorText(err), false);
  }
});

// ------------------------------------------------------------- history
$("historyBtn").addEventListener("click", async () => {
  const body = document.querySelector("#historyTable tbody");
  try {
    requireContract();
    const names = ["VendorAuthorized", "VendorRevoked", "PatchRegistered", "PatchRevoked"];
    let all = [];
    for (const n of names) all = all.concat(await contract.queryFilter(contract.filters[n](), 0));
    all.sort((a, b) => a.blockNumber - b.blockNumber || a.index - b.index);
    body.innerHTML = "";
    for (const e of all) {
      let d = "";
      if (e.fragment.name === "VendorAuthorized") d = `${e.args.name} – ${e.args.vendor}`;
      if (e.fragment.name === "VendorRevoked") d = e.args.vendor;
      if (e.fragment.name === "PatchRegistered") d = `${e.args.versionTag} by ${shortAddr(e.args.vendor)} · binary ${e.args.binaryHash}`;
      if (e.fragment.name === "PatchRevoked") d = `release ${e.args.releaseId}`;
      body.insertAdjacentHTML("beforeend", `<tr><td>${e.blockNumber}</td><td>${e.fragment.name}</td><td>${d}</td></tr>`);
    }
    if (!all.length) body.innerHTML = '<tr><td colspan="3">No events yet.</td></tr>';
  } catch (err) {
    body.innerHTML = `<tr><td colspan="3">Error: ${errorText(err)}</td></tr>`;
  }
});
