// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {FirmwareRegistry} from "../src/FirmwareRegistry.sol";

/// @dev Shared fixtures for the registry tests.
abstract contract RegistryBase is Test {
    FirmwareRegistry internal registry;

    address internal owner = makeAddr("owner");
    address internal relayer = makeAddr("relayer");
    address internal attacker = makeAddr("attacker");

    uint256 internal vendorPk = 0xA11CE;
    address internal vendorKey;
    uint256 internal vendor2Pk = 0xB0B;
    address internal vendor2Key;

    uint256 internal vendorId; // "Acme IoT"
    uint256 internal vendor2Id; // "Globex Auto"

    // NOTE: not `constant`: sha256() is a call to a precompile, and a constant would be re-evaluated
    // inline at the use site, silently consuming a pending vm.prank().
    bytes32 internal FW_V1;
    bytes32 internal FW_V2;
    bytes32 internal SBOM_V1;
    bytes32 internal MALWARE;
    bytes32 internal GLOBEX_FW;

    function setUp() public virtual {
        FW_V1 = sha256("acme-router-firmware-1.0.0");
        FW_V2 = sha256("acme-router-firmware-1.1.0");
        SBOM_V1 = sha256("acme-router-sbom-1.0.0");
        MALWARE = sha256("malware");
        GLOBEX_FW = sha256("globex-router");
        vendorKey = vm.addr(vendorPk);
        vendor2Key = vm.addr(vendor2Pk);

        registry = new FirmwareRegistry(owner);
        vm.startPrank(owner);
        vendorId = registry.registerVendor(vendorKey, "Acme IoT");
        vendor2Id = registry.registerVendor(vendor2Key, "Globex Auto");
        vm.stopPrank();
    }

    function _input(string memory product, string memory version, bytes32 fw)
        internal
        view
        returns (FirmwareRegistry.ReleaseInput memory)
    {
        return FirmwareRegistry.ReleaseInput({
            productName: product,
            version: version,
            firmwareHash: fw,
            sbomHash: SBOM_V1,
            sbomRoot: bytes32(0),
            uri: "ipfs://example"
        });
    }

    function _publishV1() internal returns (bytes32 key) {
        vm.prank(vendorKey);
        key = registry.publishRelease(_input("router", "1.0.0", FW_V1));
    }

    function _sign(uint256 pk, uint256 vId, FirmwareRegistry.ReleaseInput memory r, uint256 deadline)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = registry.publishDigest(vId, r, deadline);
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(rr, s, v);
    }
}

contract VendorManagementTest is RegistryBase {
    function test_RegisterVendor() public view {
        assertEq(vendorId, 1);
        assertEq(vendor2Id, 2);
        assertEq(registry.vendorIdOf(vendorKey), 1);
        assertEq(registry.getVendor(1).name, "Acme IoT");
        assertEq(registry.vendorCount(), 2);
    }

    function test_OnlyOwnerCanRegisterVendor() public {
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, attacker));
        registry.registerVendor(attacker, "Evil Corp");
    }

    function test_CannotRegisterSameSignerTwice() public {
        vm.prank(owner);
        vm.expectRevert(FirmwareRegistry.SignerAlreadyInUse.selector);
        registry.registerVendor(vendorKey, "Copycat");
    }

    function test_CannotRegisterZeroAddressOrEmptyName() public {
        vm.startPrank(owner);
        vm.expectRevert(FirmwareRegistry.ZeroAddress.selector);
        registry.registerVendor(address(0), "x");
        vm.expectRevert(FirmwareRegistry.EmptyField.selector);
        registry.registerVendor(makeAddr("new"), "");
        vm.stopPrank();
    }

    function test_OwnershipTransferIsTwoStep() public {
        address newOwner = makeAddr("newOwner");
        vm.prank(owner);
        registry.transferOwnership(newOwner);
        assertEq(registry.owner(), owner); // not yet
        vm.prank(newOwner);
        registry.acceptOwnership();
        assertEq(registry.owner(), newOwner);
    }

    function test_SuspendAndReinstate() public {
        vm.prank(owner);
        registry.suspendVendor(vendorId);
        assertEq(uint8(registry.getVendor(vendorId).status), uint8(FirmwareRegistry.VendorStatus.Suspended));

        vm.prank(owner);
        registry.reinstateVendor(vendorId);
        assertEq(uint8(registry.getVendor(vendorId).status), uint8(FirmwareRegistry.VendorStatus.Active));
    }

    function test_OnlyOwnerCanSuspend() public {
        vm.prank(vendorKey);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, vendorKey));
        registry.suspendVendor(vendor2Id);
    }

    function test_SuspendUnknownVendorReverts() public {
        vm.prank(owner);
        vm.expectRevert(FirmwareRegistry.UnknownVendor.selector);
        registry.suspendVendor(99);
    }

    function test_SuspendedVendorCannotPublish() public {
        vm.prank(owner);
        registry.suspendVendor(vendorId);
        vm.prank(vendorKey);
        vm.expectRevert(FirmwareRegistry.VendorNotActive.selector);
        registry.publishRelease(_input("router", "1.0.0", FW_V1));
    }

    function test_RotateSigner() public {
        _publishV1();
        address newKey = makeAddr("newKey");

        vm.prank(vendorKey);
        registry.rotateSigner(newKey);

        // old key is dead, new key works
        vm.prank(vendorKey);
        vm.expectRevert(FirmwareRegistry.NotRegisteredVendor.selector);
        registry.publishRelease(_input("router", "1.1.0", FW_V2));

        vm.prank(newKey);
        registry.publishRelease(_input("router", "1.1.0", FW_V2));

        // old releases remain valid and can be revoked by the NEW key
        assertEq(
            uint8(registry.verifyFirmware(vendorId, "router", "1.0.0", FW_V1)), uint8(FirmwareRegistry.VerifyResult.Authentic)
        );
        bytes32 key = registry.computeReleaseKey(vendorId, "router", "1.0.0");
        vm.prank(newKey);
        registry.revokeRelease(key, "old key rotated; v1 retired");
    }

    function test_RotateSignerRejectsBadTargets() public {
        vm.prank(attacker);
        vm.expectRevert(FirmwareRegistry.NotRegisteredVendor.selector);
        registry.rotateSigner(makeAddr("x"));

        vm.startPrank(vendorKey);
        vm.expectRevert(FirmwareRegistry.ZeroAddress.selector);
        registry.rotateSigner(address(0));
        vm.expectRevert(FirmwareRegistry.SignerAlreadyInUse.selector);
        registry.rotateSigner(vendor2Key);
        vm.stopPrank();
    }
}

contract PublishTest is RegistryBase {
    function test_PublishStoresRelease() public {
        vm.warp(1_700_000_000);
        bytes32 key = _publishV1();

        FirmwareRegistry.Release memory rel = registry.getRelease(key);
        assertEq(rel.vendorId, vendorId);
        assertEq(rel.firmwareHash, FW_V1);
        assertEq(rel.sbomHash, SBOM_V1);
        assertEq(rel.publishedAt, 1_700_000_000);
        assertEq(uint8(rel.status), uint8(FirmwareRegistry.ReleaseStatus.Active));
        assertEq(registry.releaseByHash(vendorId, FW_V1), key);
        assertEq(key, registry.computeReleaseKey(vendorId, "router", "1.0.0"));
    }

    function test_PublishEmitsEvent() public {
        bytes32 key = registry.computeReleaseKey(vendorId, "router", "1.0.0");
        vm.expectEmit(true, true, true, true);
        emit FirmwareRegistry.ReleasePublished(key, vendorId, FW_V1, "router", "1.0.0", SBOM_V1, bytes32(0), "ipfs://example");
        _publishV1();
    }

    // ---- attack: someone who is not an approved vendor tries to publish
    function test_AttackerCannotPublish() public {
        vm.prank(attacker);
        vm.expectRevert(FirmwareRegistry.NotRegisteredVendor.selector);
        registry.publishRelease(_input("router", "1.0.0", MALWARE));
    }

    // ---- attack: overwrite an existing release with a malicious hash
    function test_CannotOverwriteExistingRelease() public {
        _publishV1();
        vm.prank(vendorKey);
        vm.expectRevert(FirmwareRegistry.ReleaseAlreadyExists.selector);
        registry.publishRelease(_input("router", "1.0.0", MALWARE));
    }

    function test_CannotPublishSameHashTwiceForVendor() public {
        _publishV1();
        vm.prank(vendorKey);
        vm.expectRevert(FirmwareRegistry.HashAlreadyPublished.selector);
        registry.publishRelease(_input("router", "1.0.1", FW_V1));
    }

    function test_RejectsEmptyAndZeroFields() public {
        vm.startPrank(vendorKey);
        vm.expectRevert(FirmwareRegistry.EmptyField.selector);
        registry.publishRelease(_input("", "1.0.0", FW_V1));
        vm.expectRevert(FirmwareRegistry.EmptyField.selector);
        registry.publishRelease(_input("router", "", FW_V1));
        vm.expectRevert(FirmwareRegistry.ZeroHash.selector);
        registry.publishRelease(_input("router", "1.0.0", bytes32(0)));
        vm.stopPrank();
    }

    // Two vendors may use the same product name + version: namespaces are separate.
    function test_VendorsHaveSeparateNamespaces() public {
        _publishV1();
        vm.prank(vendor2Key);
        registry.publishRelease(_input("router", "1.0.0", GLOBEX_FW));

        assertEq(
            uint8(registry.verifyFirmware(vendorId, "router", "1.0.0", FW_V1)), uint8(FirmwareRegistry.VerifyResult.Authentic)
        );
        // Globex's file is NOT accepted as Acme's release
        assertEq(
            uint8(registry.verifyFirmware(vendorId, "router", "1.0.0", GLOBEX_FW)),
            uint8(FirmwareRegistry.VerifyResult.HashMismatch)
        );
    }
}

contract SignedPublishTest is RegistryBase {
    uint256 internal deadline;

    function setUp() public override {
        super.setUp();
        deadline = block.timestamp + 1 hours;
    }

    function test_RelayerSubmitsVendorSignedRelease() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        bytes memory sig = _sign(vendorPk, vendorId, r, deadline);

        vm.prank(relayer); // the vendor key itself never sends a transaction
        bytes32 key = registry.publishReleaseSigned(vendorId, r, deadline, sig);

        assertEq(registry.getRelease(key).vendorId, vendorId);
        assertEq(registry.nonces(vendorId), 1);
    }

    function test_WrongSignerRejected() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        bytes memory sig = _sign(0xBAD, vendorId, r, deadline); // attacker's own key
        vm.expectRevert(FirmwareRegistry.InvalidSignature.selector);
        registry.publishReleaseSigned(vendorId, r, deadline, sig);
    }

    // ---- attack: relayer changes the firmware hash after the vendor signed
    function test_RelayerCannotSwapPayload() public {
        FirmwareRegistry.ReleaseInput memory signed_ = _input("router", "1.0.0", FW_V1);
        bytes memory sig = _sign(vendorPk, vendorId, signed_, deadline);

        FirmwareRegistry.ReleaseInput memory evil = _input("router", "1.0.0", MALWARE);
        vm.prank(relayer);
        vm.expectRevert(FirmwareRegistry.InvalidSignature.selector);
        registry.publishReleaseSigned(vendorId, evil, deadline, sig);
    }

    // ---- attack: relayer tries to move the signature to another vendor id
    function test_SignatureNotValidForOtherVendorId() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        bytes memory sig = _sign(vendorPk, vendorId, r, deadline);
        vm.expectRevert(FirmwareRegistry.InvalidSignature.selector);
        registry.publishReleaseSigned(vendor2Id, r, deadline, sig);
    }

    function test_ExpiredSignatureRejected() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        bytes memory sig = _sign(vendorPk, vendorId, r, deadline);
        vm.warp(deadline + 1);
        vm.expectRevert(FirmwareRegistry.SignatureExpired.selector);
        registry.publishReleaseSigned(vendorId, r, deadline, sig);
    }

    // ---- attack: replay the exact same signed message
    function test_ReplayRejected() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        bytes memory sig = _sign(vendorPk, vendorId, r, deadline);
        registry.publishReleaseSigned(vendorId, r, deadline, sig);

        vm.expectRevert(FirmwareRegistry.InvalidSignature.selector); // nonce moved on
        registry.publishReleaseSigned(vendorId, r, deadline, sig);
    }

    // ---- attack: replay on a different chain (e.g. testnet signature used on mainnet)
    function test_CrossChainReplayRejected() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        bytes memory sig = _sign(vendorPk, vendorId, r, deadline);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(FirmwareRegistry.InvalidSignature.selector);
        registry.publishReleaseSigned(vendorId, r, deadline, sig);
    }

    // ---- attack: replay against a second deployment of the registry
    function test_CrossContractReplayRejected() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        bytes memory sig = _sign(vendorPk, vendorId, r, deadline);

        FirmwareRegistry other = new FirmwareRegistry(owner);
        vm.prank(owner);
        other.registerVendor(vendorKey, "Acme IoT");

        vm.expectRevert(FirmwareRegistry.InvalidSignature.selector);
        other.publishReleaseSigned(1, r, deadline, sig);
    }

    // ---- attack: signature malleability (flip s -> n - s). OpenZeppelin ECDSA rejects high-s values.
    function test_MalleableSignatureRejected() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        bytes32 digest = registry.publishDigest(vendorId, r, deadline);
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(vendorPk, digest);

        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 sHigh = bytes32(n - uint256(s));
        uint8 vFlipped = v == 27 ? 28 : 27;

        vm.expectRevert(); // ECDSAInvalidSignatureS
        registry.publishReleaseSigned(vendorId, r, deadline, abi.encodePacked(rr, sHigh, vFlipped));
    }

    function test_GarbageSignatureRejected() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        vm.expectRevert(); // ECDSAInvalidSignatureLength
        registry.publishReleaseSigned(vendorId, r, deadline, hex"1234");
    }

    function test_SuspendedVendorSignatureRejected() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        bytes memory sig = _sign(vendorPk, vendorId, r, deadline);
        vm.prank(owner);
        registry.suspendVendor(vendorId);
        vm.expectRevert(FirmwareRegistry.VendorNotActive.selector);
        registry.publishReleaseSigned(vendorId, r, deadline, sig);
    }

    function test_UnknownVendorRejected() public {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        vm.expectRevert(FirmwareRegistry.UnknownVendor.selector);
        registry.publishReleaseSigned(77, r, deadline, hex"");
    }

    function test_NonceIncrementsPerPublication() public {
        FirmwareRegistry.ReleaseInput memory a = _input("router", "1.0.0", FW_V1);
        registry.publishReleaseSigned(vendorId, a, deadline, _sign(vendorPk, vendorId, a, deadline));
        FirmwareRegistry.ReleaseInput memory b = _input("router", "1.1.0", FW_V2);
        registry.publishReleaseSigned(vendorId, b, deadline, _sign(vendorPk, vendorId, b, deadline));
        assertEq(registry.nonces(vendorId), 2);
    }
}

contract VerifyAndRevokeTest is RegistryBase {
    function _verify(string memory ver, bytes32 h) internal view returns (FirmwareRegistry.VerifyResult) {
        return registry.verifyFirmware(vendorId, "router", ver, h);
    }

    function test_AuthenticFirmwareVerifies() public {
        _publishV1();
        assertEq(uint8(_verify("1.0.0", FW_V1)), uint8(FirmwareRegistry.VerifyResult.Authentic));
    }

    // ---- the headline scenario: a SolarWinds-style tampered update is blocked
    function test_TamperedFirmwareDetected() public {
        _publishV1();
        bytes32 tampered = sha256("acme-router-firmware-1.0.0 + backdoor");
        assertEq(uint8(_verify("1.0.0", tampered)), uint8(FirmwareRegistry.VerifyResult.HashMismatch));
    }

    function test_UnknownReleaseNotFound() public {
        _publishV1();
        assertEq(uint8(_verify("9.9.9", FW_V1)), uint8(FirmwareRegistry.VerifyResult.NotFound));
        assertEq(
            uint8(registry.verifyFirmware(vendor2Id, "router", "1.0.0", FW_V1)),
            uint8(FirmwareRegistry.VerifyResult.NotFound)
        );
        assertEq(
            uint8(registry.verifyFirmware(1234, "router", "1.0.0", FW_V1)), uint8(FirmwareRegistry.VerifyResult.NotFound)
        );
    }

    function test_VerifyByHashAndKey() public {
        bytes32 key = _publishV1();
        (FirmwareRegistry.VerifyResult res, bytes32 foundKey) = registry.verifyByHash(vendorId, FW_V1);
        assertEq(uint8(res), uint8(FirmwareRegistry.VerifyResult.Authentic));
        assertEq(foundKey, key);

        (res,) = registry.verifyByHash(vendorId, sha256("nope"));
        assertEq(uint8(res), uint8(FirmwareRegistry.VerifyResult.NotFound));

        assertEq(uint8(registry.verifyByKey(key, FW_V1)), uint8(FirmwareRegistry.VerifyResult.Authentic));
    }

    function test_RevokedReleaseFailsVerification() public {
        bytes32 key = _publishV1();
        vm.prank(vendorKey);
        registry.revokeRelease(key, "CVE-2026-0001: auth bypass");

        assertEq(uint8(_verify("1.0.0", FW_V1)), uint8(FirmwareRegistry.VerifyResult.Revoked));
        FirmwareRegistry.Release memory rel = registry.getRelease(key);
        assertEq(uint8(rel.status), uint8(FirmwareRegistry.ReleaseStatus.Revoked));
        assertGt(rel.revokedAt, 0);
    }

    function test_RevokeEmitsEvent() public {
        bytes32 key = _publishV1();
        vm.expectEmit(true, true, false, true);
        emit FirmwareRegistry.ReleaseRevoked(key, vendorId, "bad build");
        vm.prank(vendorKey);
        registry.revokeRelease(key, "bad build");
    }

    // ---- attack: another approved vendor / outsider revokes a competitor's release (DoS)
    function test_OnlyOwningVendorCanRevoke() public {
        bytes32 key = _publishV1();
        vm.prank(vendor2Key);
        vm.expectRevert(FirmwareRegistry.NotReleaseOwner.selector);
        registry.revokeRelease(key, "sabotage");

        vm.prank(attacker);
        vm.expectRevert(FirmwareRegistry.NotReleaseOwner.selector);
        registry.revokeRelease(key, "sabotage");

        vm.prank(owner); // even the registry owner cannot rewrite a vendor's release
        vm.expectRevert(FirmwareRegistry.NotReleaseOwner.selector);
        registry.revokeRelease(key, "admin override");
    }

    function test_RevokeUnknownAndDoubleRevoke() public {
        vm.prank(vendorKey);
        vm.expectRevert(FirmwareRegistry.ReleaseNotFound.selector);
        registry.revokeRelease(bytes32(uint256(1)), "x");

        bytes32 key = _publishV1();
        vm.startPrank(vendorKey);
        registry.revokeRelease(key, "once");
        vm.expectRevert(FirmwareRegistry.AlreadyRevoked.selector);
        registry.revokeRelease(key, "twice");
        vm.stopPrank();
    }

    // ---- attack: rollback. After revocation the version cannot be republished / reactivated.
    function test_RevokedReleaseCannotBeReactivated() public {
        bytes32 key = _publishV1();
        vm.startPrank(vendorKey);
        registry.revokeRelease(key, "vulnerable");
        vm.expectRevert(FirmwareRegistry.ReleaseAlreadyExists.selector);
        registry.publishRelease(_input("router", "1.0.0", FW_V1));
        vm.stopPrank();
        assertEq(uint8(_verify("1.0.0", FW_V1)), uint8(FirmwareRegistry.VerifyResult.Revoked));
    }

    function test_SuspensionBlocksAndReinstatementRestores() public {
        _publishV1();
        vm.prank(owner);
        registry.suspendVendor(vendorId);
        assertEq(uint8(_verify("1.0.0", FW_V1)), uint8(FirmwareRegistry.VerifyResult.VendorSuspended));

        vm.prank(owner);
        registry.reinstateVendor(vendorId);
        assertEq(uint8(_verify("1.0.0", FW_V1)), uint8(FirmwareRegistry.VerifyResult.Authentic));
    }

    function test_GetReleaseRevertsForUnknown() public {
        vm.expectRevert(FirmwareRegistry.ReleaseNotFound.selector);
        registry.getRelease(bytes32(uint256(123)));
    }

    /// @dev Property: no file other than the registered one can ever verify as Authentic.
    function testFuzz_OnlyRegisteredHashIsAuthentic(bytes32 candidate) public {
        _publishV1();
        FirmwareRegistry.VerifyResult res = _verify("1.0.0", candidate);
        if (candidate == FW_V1) {
            assertEq(uint8(res), uint8(FirmwareRegistry.VerifyResult.Authentic));
        } else {
            assertEq(uint8(res), uint8(FirmwareRegistry.VerifyResult.HashMismatch));
        }
    }

    /// @dev Property: nobody but the vendor key can publish, whoever they are.
    function testFuzz_OnlyVendorKeyCanPublish(address caller) public {
        vm.assume(caller != vendorKey && caller != vendor2Key);
        vm.prank(caller);
        vm.expectRevert(FirmwareRegistry.NotRegisteredVendor.selector);
        registry.publishRelease(_input("router", "1.0.0", FW_V1));
    }

    /// @dev Property: a signature from any key other than the vendor's is rejected.
    function testFuzz_ForeignSignaturesRejected(uint256 pk) public {
        pk = bound(pk, 1, 115792089237316195423570985008687907852837564279074904382605163141518161494336);
        vm.assume(pk != vendorPk);
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        uint256 dl = block.timestamp + 1 days;
        bytes memory sig = _sign(pk, vendorId, r, dl);
        vm.expectRevert(FirmwareRegistry.InvalidSignature.selector);
        registry.publishReleaseSigned(vendorId, r, dl, sig);
    }
}

contract SbomMerkleTest is RegistryBase {
    struct Comp {
        string name;
        string ver;
        bytes32 h;
    }

    bytes32[4] internal leaves;
    bytes32 internal root;

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function setUp() public override {
        super.setUp();
        leaves[0] = registry.computeComponentLeaf("busybox", "1.36.1", sha256("busybox"));
        leaves[1] = registry.computeComponentLeaf("openssl", "3.0.13", sha256("openssl"));
        leaves[2] = registry.computeComponentLeaf("linux-kernel", "5.15.0", sha256("kernel"));
        leaves[3] = registry.computeComponentLeaf("zlib", "1.3.1", sha256("zlib"));
        root = _hashPair(_hashPair(leaves[0], leaves[1]), _hashPair(leaves[2], leaves[3]));
    }

    function _publishWithRoot() internal returns (bytes32 key) {
        FirmwareRegistry.ReleaseInput memory r = _input("router", "1.0.0", FW_V1);
        r.sbomRoot = root;
        vm.prank(vendorKey);
        key = registry.publishRelease(r);
    }

    function _proofForLeaf0() internal view returns (bytes32[] memory proof) {
        proof = new bytes32[](2);
        proof[0] = leaves[1];
        proof[1] = _hashPair(leaves[2], leaves[3]);
    }

    function test_ComponentInSbomVerifies() public {
        bytes32 key = _publishWithRoot();
        assertTrue(registry.verifySbomComponent(key, "busybox", "1.36.1", sha256("busybox"), _proofForLeaf0()));
    }

    // ---- "is the vulnerable log4j in this firmware?" -> a component that is NOT in the SBOM fails
    function test_ComponentNotInSbomFails() public {
        bytes32 key = _publishWithRoot();
        assertFalse(registry.verifySbomComponent(key, "log4j-core", "2.14.1", sha256("log4j"), _proofForLeaf0()));
    }

    function test_ComponentWithWrongVersionOrHashFails() public {
        bytes32 key = _publishWithRoot();
        // right component, tampered binary hash
        assertFalse(registry.verifySbomComponent(key, "busybox", "1.36.1", sha256("busybox-backdoored"), _proofForLeaf0()));
        // right component, different version
        assertFalse(registry.verifySbomComponent(key, "busybox", "1.00.0", sha256("busybox"), _proofForLeaf0()));
    }

    // ---- second pre-image attack: the contract derives the leaf itself, so an attacker cannot
    //      pass an inner node (hash of two leaves) off as a component with a shortened proof.
    function test_InnerNodeCannotPassAsComponent() public {
        bytes32 key = _publishWithRoot();
        bytes32[] memory shortProof = new bytes32[](1);
        shortProof[0] = _hashPair(leaves[2], leaves[3]);
        // whatever fields the attacker invents, hash(fields) can never equal the inner node
        assertFalse(registry.verifySbomComponent(key, "anything", "0", _hashPair(leaves[0], leaves[1]), shortProof));
    }

    function test_ProofFromAnotherReleaseFails() public {
        _publishWithRoot();
        FirmwareRegistry.ReleaseInput memory other = _input("router", "2.0.0", FW_V2);
        other.sbomRoot = keccak256("a completely different sbom");
        vm.prank(vendorKey);
        bytes32 otherKey = registry.publishRelease(other);
        assertFalse(registry.verifySbomComponent(otherKey, "busybox", "1.36.1", sha256("busybox"), _proofForLeaf0()));
    }

    function test_UnknownReleaseReturnsFalse() public view {
        assertFalse(registry.verifySbomComponent(bytes32(uint256(5)), "busybox", "1.36.1", sha256("busybox"), new bytes32[](0)));
    }

    function test_LeafEncodingIsStable() public view {
        bytes32 expected = keccak256(bytes.concat(keccak256(abi.encode("busybox", "1.36.1", sha256("busybox")))));
        assertEq(leaves[0], expected);
    }
}
