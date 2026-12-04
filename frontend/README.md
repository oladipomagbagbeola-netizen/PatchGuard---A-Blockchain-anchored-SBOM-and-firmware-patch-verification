# PatchGuard – Front-end Web Interface

Front-end for the PatchGuard smart contract (`contracts/PatchRegistry.sol`).
Written by **Chandan Sarker**.

## What it does
| Tab | Who | What |
|---|---|---|
| 1. Connect | Everyone | Connect to a local Anvil node or MetaMask, enter the contract address, choose an account. Shows the account's role (admin / vendor / public). |
| 2. Verify a file | Anyone | Drag and drop a firmware file. It is hashed with **SHA-256 in the browser** (Web Crypto API). The hash is checked with `verifyBinaryHash()`. Result: **AUTHENTIC**, **REVOKED**, **UNTRUSTED VENDOR** or **NOT FOUND** (tampered / unofficial). |
| 3. Publish a patch | Authorized vendor | Hashes the firmware and the SBOM file, then calls `registerPatch()`. Shows the release ID from the `PatchRegistered` event. |
| 4. Revoke a patch | Publishing vendor | Lists the vendor's own releases (from events) and calls `revokePatch()`. |
| 5. Admin: vendors | Registry admin | `authorizeVendor()` / `revokeVendor()`. |
| 6. History | Anyone | Shows all on-chain events in order. |

Errors from the contract's `require()` checks (for example *"Caller is not an authorized software vendor"*) are shown on the page.

## How to run
1. Start a local blockchain: `anvil`
2. Deploy `PatchRegistry.sol` and copy the contract address.
3. In this folder, run: `python -m http.server 8000`
4. Open http://localhost:8000, choose **Local Anvil node**, paste the contract address and click **Connect**.

## Demo files (`samples/`)
- `EdgeRouter_v1.0.0.bin` + `EdgeRouter_v1.0.0_sbom.json`: official release
- `EdgeRouter_v1.0.0_TAMPERED.bin`: same file with malicious bytes added, which is shown as **NOT FOUND**
- `EdgeRouter_v1.1.0.bin` + `EdgeRouter_v1.1.0_sbom.json`: a second release

## Files
- `index.html`: page layout (6 tabs)
- `app.js`: SHA-256 file hashing, ethers.js contract calls, events
- `style.css`: styles
