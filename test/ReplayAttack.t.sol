// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {NaiveRegistry} from "../src/demo/NaiveRegistry.sol";
import {FirmwareRegistry} from "../src/FirmwareRegistry.sol";

/// @notice Attack demo in the style of SimpleBank_Attack: the same attack is run against the naive
///         design (it succeeds) and against FirmwareRegistry (it fails).
///
///         Scenario ("rollback via signature replay"):
///           1. Vendor signs "firmware X is active" and it is published.
///           2. Vendor finds a vulnerability and signs/submits "firmware X is NOT active" (revocation).
///           3. Attacker replays the OLD signature from step 1 to make X look official again, then
///              pushes the vulnerable image to devices that trust the registry.
contract ReplayAttackTest is Test {
    uint256 internal vendorPk = 0xA11CE;
    address internal vendor;
    address internal attacker = makeAddr("attacker");
    bytes32 internal VULN_FW; // not `constant`: sha256() is a precompile call that would eat vm.prank

    function setUp() public {
        vendor = vm.addr(vendorPk);
        VULN_FW = sha256("router-firmware-1.0.0 (has CVE)");
    }

    function _naiveSign(bytes32 fw, bool active) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 digest = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", keccak256(abi.encodePacked(fw, active)))
        );
        (v, r, s) = vm.sign(vendorPk, digest);
    }

    /// The attack SUCCEEDS against the naive registry.
    function test_Attack_ReplayReactivatesRevokedFirmware_NaiveRegistry() public {
        NaiveRegistry naive = new NaiveRegistry(vendor);

        // 1. vendor publishes
        (uint8 v1, bytes32 r1, bytes32 s1) = _naiveSign(VULN_FW, true);
        naive.setStatusSigned(VULN_FW, true, v1, r1, s1);
        assertTrue(naive.isActive(VULN_FW));

        // 2. vendor revokes after finding the bug
        (uint8 v2, bytes32 r2, bytes32 s2) = _naiveSign(VULN_FW, false);
        naive.setStatusSigned(VULN_FW, false, v2, r2, s2);
        assertFalse(naive.isActive(VULN_FW));

        // 3. attacker replays the old signature: vulnerable firmware is "official" again
        vm.prank(attacker);
        naive.setStatusSigned(VULN_FW, true, v1, r1, s1);
        assertTrue(naive.isActive(VULN_FW), "attack succeeded: revoked firmware re-activated");
    }

    /// The same attack FAILS against FirmwareRegistry.
    function test_Defence_ReplayFails_FirmwareRegistry() public {
        address owner = makeAddr("owner");
        FirmwareRegistry reg = new FirmwareRegistry(owner);
        vm.prank(owner);
        uint256 vendorId = reg.registerVendor(vendor, "Acme IoT");

        FirmwareRegistry.ReleaseInput memory r = FirmwareRegistry.ReleaseInput({
            productName: "router",
            version: "1.0.0",
            firmwareHash: VULN_FW,
            sbomHash: sha256("sbom"),
            sbomRoot: bytes32(0),
            uri: ""
        });
        uint256 deadline = block.timestamp + 1 days;

        // 1. vendor signs, someone submits
        bytes32 digest = reg.publishDigest(vendorId, r, deadline);
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(vendorPk, digest);
        bytes memory sig = abi.encodePacked(rr, s, v);
        bytes32 key = reg.publishReleaseSigned(vendorId, r, deadline, sig);

        // 2. vendor revokes
        vm.prank(vendor);
        reg.revokeRelease(key, "CVE found");

        // 3. attacker replays the old signature -> rejected (nonce already consumed) ...
        vm.prank(attacker);
        vm.expectRevert(FirmwareRegistry.InvalidSignature.selector);
        reg.publishReleaseSigned(vendorId, r, deadline, sig);

        // ... and even a brand-new valid signature could not bring the release back (immutability)
        digest = reg.publishDigest(vendorId, r, deadline);
        (v, rr, s) = vm.sign(vendorPk, digest);
        vm.expectRevert(FirmwareRegistry.ReleaseAlreadyExists.selector);
        reg.publishReleaseSigned(vendorId, r, deadline, abi.encodePacked(rr, s, v));

        assertEq(
            uint8(reg.verifyFirmware(vendorId, "router", "1.0.0", VULN_FW)), uint8(FirmwareRegistry.VerifyResult.Revoked)
        );
    }
}
