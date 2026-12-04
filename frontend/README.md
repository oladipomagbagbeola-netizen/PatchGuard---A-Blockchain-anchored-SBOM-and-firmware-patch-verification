# PatchGuard – Front-end Web Interface

Front-end for the PatchGuard smart contract (`src/FirmwareRegistry.sol`).
Written by **Chandan Sarker**.

## What it does
| Tab | Who | What |
|---|---|---|
| 1. Connect | Everyone | Connect to a local Anvil node or MetaMask, enter the contract address, choose an account. Shows the account's role (admin / vendor / public). |
| 2. Verify a file | Anyone | Choose the vendor, drop a firmware file. It is hashed with **SHA-256 in the browser** (Web Crypto API). With product + version it calls `verifyFirmware()`, otherwise `verifyByHash()`. Result: **AUTHENTIC**, **HASH MISMATCH**, **REVOKED**, **VENDOR SUSPENDED** or **NOT FOUND**. |
| 3. Publish a release | Registered vendor | Hashes the firmware and the SBOM file, then calls `publishRelease()`. Shows the release key from the `ReleasePublished` event. |
| 4. Revoke a release | Publishing vendor | Lists the vendor's own releases (from events) and calls `revokeRelease()` with a reason. |
| 5. Admin: vendors | Registry owner | `registerVendor()`, and Suspend / Reinstate buttons (`suspendVendor()` / `reinstateVendor()`). |
| 6. History | Anyone | Shows all on-chain events in order. |

The contract's custom errors are decoded and shown in plain English (for example *"This account is not a registered vendor."*).

## How to run
1. Start a local blockchain: `anvil`
2. Deploy `FirmwareRegistry.sol` (constructor argument: the owner address) and copy the contract address.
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
