// app.js – PatchGuard front-end (Chandan Sarker)
// Hashes files with SHA-256 in the browser and talks to the FirmwareRegistry
// smart contract (src/FirmwareRegistry.sol) with ethers.js – either a local
// Anvil node or MetaMask.

// ---- Contract interface (ABI) – must match src/FirmwareRegistry.sol ----
const ABI = [
  "function owner() view returns (address)",
  "function vendorCount() view returns (uint256)",
  "function vendorIdOf(address) view returns (uint256)",
  "function getVendor(uint256 vendorId) view returns (tuple(string name, address signer, uint8 status))",
  "function registerVendor(address signer, string name) returns (uint256)",
  "function suspendVendor(uint256 vendorId)",
  "function reinstateVendor(uint256 vendorId)",
  "function publishRelease(tuple(string productName, string version, bytes32 firmwareHash, bytes32 sbomHash, bytes32 sbomRoot, string uri) r) returns (bytes32)",
  "function revokeRelease(bytes32 releaseKey, string reason)",
  "function verifyFirmware(uint256 vendorId, string productName, string version, bytes32 firmwareHash) view returns (uint8)",
  "function verifyByHash(uint256 vendorId, bytes32 firmwareHash) view returns (uint8, bytes32)",
  "function getRelease(bytes32 releaseKey) view returns (tuple(uint256 vendorId, bytes32 firmwareHash, bytes32 sbomHash, bytes32 sbomRoot, string uri, uint64 publishedAt, uint64 revokedAt, uint8 status))",
  "function computeReleaseKey(uint256 vendorId, string productName, string version) pure returns (bytes32)",
  "event VendorRegistered(uint256 indexed vendorId, address indexed signer, string name)",
  "event VendorStatusChanged(uint256 indexed vendorId, uint8 status)",
  "event SignerRotated(uint256 indexed vendorId, address indexed oldSigner, address indexed newSigner)",
  "event ReleasePublished(bytes32 indexed releaseKey, uint256 indexed vendorId, bytes32 indexed firmwareHash, string productName, string version, bytes32 sbomHash, bytes32 sbomRoot, string uri)",
  "event ReleaseRevoked(bytes32 indexed releaseKey, uint256 indexed vendorId, string reason)",
  // custom errors, so the page can show a clear message when the contract says no
  "error NotRegisteredVendor()", "error VendorNotActive()", "error UnknownVendor()", "error SignerAlreadyInUse()",
  "error ZeroAddress()", "error EmptyField()", "error ZeroHash()", "error ReleaseAlreadyExists()",
  "error HashAlreadyPublished()", "error ReleaseNotFound()", "error NotReleaseOwner()", "error AlreadyRevoked()",
  "error SignatureExpired()", "error InvalidSignature()", "error OwnableUnauthorizedAccount(address account)"
];

// Plain-English text for each custom error
const ERRORS = {
  NotRegisteredVendor: "This account is not a registered vendor.",
  VendorNotActive: "This vendor is suspended and cannot publish.",
  UnknownVendor: "Unknown vendor ID.",
  SignerAlreadyInUse: "This address is already used by a vendor.",
  ZeroAddress: "The address cannot be empty (0x0).",
  EmptyField: "A required field is empty.",
  ZeroHash: "A file hash is missing.",
  ReleaseAlreadyExists: "This product and version is already published.",
  HashAlreadyPublished: "This exact firmware file is already published.",
  ReleaseNotFound: "Release not found.",
  NotReleaseOwner: "Only the vendor that published this release can revoke it.",
  AlreadyRevoked: "This release is already revoked.",
  OwnableUnauthorizedAccount: "Only the registry owner can do this."
};

const VENDOR_STATUS = ["None", "Active", "Suspended"];
const RELEASE_STATUS = ["None", "Active", "Revoked"];
// VerifyResult enum in the contract: 0 NotFound, 1 Authentic, 2 HashMismatch, 3 Revoked, 4 VendorSuspended

let provider = null;   // connection to the blockchain
let signer = null;     // the account that signs transactions
let contract = null;   // FirmwareRegistry contract object
let myVendorId = 0n;   // vendor ID of the selected account (0 = not a vendor)
const hashes = {};     // file hashes, e.g. hashes.verify = "0x..."

const $ = (id) => document.getElementById(id);

// ---------------------------------------------------------------- tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(btn.dataset.tab).classList.add("active");
    if (contract && btn.dataset.tab === "admin") loadVendors().catch(() => {});
  });
});

// ---------------------------------------------------------- helpers
function show(id, text, ok = true) {
  const el = $(id);
  el.textContent = text;
  el.className = "msg " + (ok ? "ok" : "err");
}

function errorText(err) {
  // Turn a contract revert into readable text (custom errors first)
  try {
    const data = err?.data || err?.info?.error?.data || err?.error?.data;
    if (data && contract) {
      const parsed = contract.interface.parseError(data);
      if (parsed) return ERRORS[parsed.name] || parsed.name;
    }
  } catch (e) { /* not a known error */ }
  if (err?.revert?.name) return ERRORS[err.revert.name] || err.revert.name;
  return err?.reason || err?.shortMessage || err?.message || String(err);
}

function requireContract() {
  if (!contract) throw new Error("Please connect first (tab 1).");
}

function shortAddr(a) {
  return a.slice(0, 6) + "…" + a.slice(-4);
}

function when(ts) {
  return Number(ts) > 0 ? new Date(Number(ts) * 1000).toLocaleString() : "-";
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

// Read every vendor (IDs start at 1)
async function getVendors() {
  const count = Number(await contract.vendorCount());
  const list = [];
  for (let id = 1; id <= count; id++) {
    const v = await contract.getVendor(id);
    list.push({ id, name: v.name, signer: v.signer, status: Number(v.status) });
  }
  return list;
}

async function fillVendorDropdown() {
  const sel = $("vVendor");
  const vendors = await getVendors();
  sel.innerHTML = vendors.length ? "" : '<option value="">No vendors yet</option>';
  vendors.forEach((v) => {
    const o = document.createElement("option");
    o.value = v.id;
    o.textContent = `#${v.id} ${v.name}${v.status === 2 ? " (suspended)" : ""}`;
    sel.appendChild(o);
  });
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

$("account").addEventListener("change", () => useAccount().catch((e) => show("connectMsg", "Error: " + errorText(e), false)));

async function useAccount() {
  signer = await provider.getSigner($("account").value);
  contract = new ethers.Contract($("contractAddress").value.trim(), ABI, signer);
  const me = await signer.getAddress();
  const owner = await contract.owner();
  myVendorId = await contract.vendorIdOf(me);
  const roles = [];
  if (me.toLowerCase() === owner.toLowerCase()) roles.push("Registry owner");
  if (myVendorId > 0n) {
    const v = await contract.getVendor(myVendorId);
    roles.push(`Vendor #${myVendorId} (${v.name}, ${VENDOR_STATUS[Number(v.status)]})`);
  }
  $("role").textContent = roles.length ? roles.join(" + ") : "Public user (can only verify)";
  $("ownerAddr").textContent = owner;
  $("connBadge").textContent = "Connected: " + shortAddr(me);
  $("connBadge").className = "badge on";
  await fillVendorDropdown();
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
    const vendorId = $("vVendor").value;
    if (!vendorId) throw new Error("Choose a vendor first.");
    const product = $("vProduct").value.trim();
    const version = $("vVersion").value.trim();

    let result, key;
    if (product && version) {
      // check against one exact release (vendor + product + version)
      result = Number(await contract.verifyFirmware(vendorId, product, version, hashes.verify));
      key = await contract.computeReleaseKey(vendorId, product, version);
    } else {
      // look the file up by its hash only
      const r = await contract.verifyByHash(vendorId, hashes.verify);
      result = Number(r[0]);
      key = r[1];
    }

    let rel = null;
    if (result !== 0) rel = await contract.getRelease(key);
    const vendor = await contract.getVendor(vendorId);

    if (result === 1) {
      box.className = "result auth";
      box.innerHTML = `<h3>✔ AUTHENTIC – safe to install</h3>
        Vendor: <b>${vendor.name}</b> (ID ${vendorId})<br>
        Published: ${when(rel.publishedAt)}<br>
        SBOM hash: <code>${rel.sbomHash}</code><br>
        Release key: <code>${key}</code>`;
    } else if (result === 2) {
      box.className = "result revoked";
      box.innerHTML = `<h3>✖ HASH MISMATCH – tampered or wrong file</h3>
        This release exists, but your file's hash is different from the official one.<br>
        Official hash: <code>${rel.firmwareHash}</code><br>Your file: <code>${hashes.verify}</code>`;
    } else if (result === 3) {
      box.className = "result revoked";
      box.innerHTML = `<h3>✖ REVOKED – do NOT install</h3>
        ${vendor.name} revoked this release on ${when(rel.revokedAt)}. It may be vulnerable or compromised.`;
    } else if (result === 4) {
      box.className = "result revoked";
      box.innerHTML = `<h3>✖ VENDOR SUSPENDED – do NOT install</h3>
        The registry owner suspended ${vendor.name} (for example, its key may be stolen).`;
    } else {
      box.className = "result unknown";
      box.innerHTML = `<h3>⚠ NOT FOUND – unverified or tampered file</h3>
        No official release from ${vendor.name} matches this ${product && version ? "product and version" : "file hash"}. The file may have been modified or it is not an official release.`;
    }
  } catch (err) {
    box.className = "msg err";
    box.textContent = "Error: " + errorText(err);
  }
});

// ------------------------------------------------------------- publish
$("binFile").addEventListener("change", (e) => hashInto(e.target.files[0], "bin", "binHash", "Firmware SHA-256"));
$("sbomFile").addEventListener("change", (e) => hashInto(e.target.files[0], "sbom", "sbomHash", "SBOM SHA-256"));

$("publishBtn").addEventListener("click", async () => {
  try {
    requireContract();
    const product = $("productName").value.trim();
    const version = $("versionTag").value.trim();
    if (!product || !version) throw new Error("Enter the product name and version.");
    if (!hashes.bin || !hashes.sbom) throw new Error("Choose both the firmware file and the SBOM file.");
    show("publishMsg", "Sending transaction… (sign it if MetaMask asks)");
    const release = {
      productName: product,
      version: version,
      firmwareHash: hashes.bin,
      sbomHash: hashes.sbom,
      sbomRoot: ethers.ZeroHash, // component Merkle root is not used by this page
      uri: $("uri").value.trim()
    };
    const tx = await contract.publishRelease(release);
    const receipt = await tx.wait();
    const ev = receipt.logs.map((l) => { try { return contract.interface.parseLog(l); } catch { return null; } })
                           .find((x) => x && x.name === "ReleasePublished");
    show("publishMsg", `✔ Published in block ${receipt.blockNumber}\nRelease key: ${ev ? ev.args.releaseKey : "-"}\nTransaction: ${tx.hash}`);
  } catch (err) {
    show("publishMsg", "Error: " + errorText(err), false);
  }
});

// -------------------------------------------------------------- revoke
async function loadMyReleases() {
  requireContract();
  const sel = $("myReleases");
  sel.innerHTML = "";
  if (myVendorId === 0n) {
    sel.innerHTML = '<option value="">This account is not a vendor</option>';
    return;
  }
  const events = await contract.queryFilter(contract.filters.ReleasePublished(null, myVendorId), 0);
  if (!events.length) {
    sel.innerHTML = '<option value="">No releases published by this vendor</option>';
    return;
  }
  for (const e of events) {
    const rel = await contract.getRelease(e.args.releaseKey);
    const o = document.createElement("option");
    o.value = e.args.releaseKey;
    o.textContent = `${e.args.productName} ${e.args.version}${Number(rel.status) === 2 ? " (already revoked)" : ""}`;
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
    const key = $("myReleases").value;
    if (!key) throw new Error("Choose a release first (click Refresh my releases).");
    const reason = $("revokeReason").value.trim() || "No reason given";
    const tx = await contract.revokeRelease(key, reason);
    await tx.wait();
    show("revokeMsg", `✔ Release revoked. Reason: ${reason}\nTransaction: ${tx.hash}`);
    await loadMyReleases();
  } catch (err) {
    show("revokeMsg", "Error: " + errorText(err), false);
  }
});

// --------------------------------------------------------------- admin
async function loadVendors() {
  const body = document.querySelector("#vendorTable tbody");
  const vendors = await getVendors();
  body.innerHTML = vendors.length ? "" : '<tr><td colspan="5">No vendors yet.</td></tr>';
  vendors.forEach((v) => {
    const action = v.status === 1
      ? `<button class="danger small" data-act="suspend" data-id="${v.id}">Suspend</button>`
      : `<button class="small" data-act="reinstate" data-id="${v.id}">Reinstate</button>`;
    body.insertAdjacentHTML("beforeend",
      `<tr><td>${v.id}</td><td>${v.name}</td><td><code>${v.signer}</code></td><td>${VENDOR_STATUS[v.status]}</td><td>${action}</td></tr>`);
  });
}

$("regBtn").addEventListener("click", async () => {
  try {
    requireContract();
    const addr = $("vendorAddr").value.trim();
    const name = $("vendorName").value.trim();
    if (!ethers.isAddress(addr)) throw new Error("Enter a valid vendor address.");
    if (!name) throw new Error("Enter the vendor name.");
    const tx = await contract.registerVendor(addr, name);
    await tx.wait();
    await loadVendors();
    await fillVendorDropdown();
    show("adminMsg", `✔ ${name} (${addr}) is now a registered vendor.`);
  } catch (err) {
    show("adminMsg", "Error: " + errorText(err), false);
  }
});

// Suspend / Reinstate buttons inside the vendor table
document.querySelector("#vendorTable tbody").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-act]");
  if (!btn) return;
  try {
    const id = btn.dataset.id;
    const tx = btn.dataset.act === "suspend" ? await contract.suspendVendor(id) : await contract.reinstateVendor(id);
    await tx.wait();
    show("adminMsg", `✔ Vendor #${id} ${btn.dataset.act === "suspend" ? "suspended" : "reinstated"}.`);
    await loadVendors();
    await fillVendorDropdown();
  } catch (err) {
    show("adminMsg", "Error: " + errorText(err), false);
  }
});

// ------------------------------------------------------------- history
$("historyBtn").addEventListener("click", async () => {
  const body = document.querySelector("#historyTable tbody");
  try {
    requireContract();
    const names = ["VendorRegistered", "VendorStatusChanged", "SignerRotated", "ReleasePublished", "ReleaseRevoked"];
    let all = [];
    for (const n of names) all = all.concat(await contract.queryFilter(contract.filters[n](), 0));
    all.sort((a, b) => a.blockNumber - b.blockNumber || a.index - b.index);
    body.innerHTML = "";
    for (const e of all) {
      const a = e.args;
      let d = "";
      if (e.fragment.name === "VendorRegistered") d = `#${a.vendorId} ${a.name} – ${a.signer}`;
      if (e.fragment.name === "VendorStatusChanged") d = `vendor #${a.vendorId} → ${VENDOR_STATUS[Number(a.status)]}`;
      if (e.fragment.name === "SignerRotated") d = `vendor #${a.vendorId}: ${shortAddr(a.oldSigner)} → ${shortAddr(a.newSigner)}`;
      if (e.fragment.name === "ReleasePublished") d = `${a.productName} ${a.version} by vendor #${a.vendorId} · firmware ${a.firmwareHash}`;
      if (e.fragment.name === "ReleaseRevoked") d = `release ${a.releaseKey.slice(0, 18)}… by vendor #${a.vendorId} · reason: ${a.reason}`;
      body.insertAdjacentHTML("beforeend", `<tr><td>${e.blockNumber}</td><td>${e.fragment.name}</td><td>${d}</td></tr>`);
    }
    if (!all.length) body.innerHTML = '<tr><td colspan="3">No events yet.</td></tr>';
  } catch (err) {
    body.innerHTML = `<tr><td colspan="3">Error: ${errorText(err)}</td></tr>`;
  }
});
