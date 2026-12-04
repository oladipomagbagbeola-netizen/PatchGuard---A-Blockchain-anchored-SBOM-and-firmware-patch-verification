// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/// @title FirmwareRegistry
/// @notice On-chain registry of official firmware hashes and Software Bills of Materials (SBOMs).
///         Vendors publish the SHA-256 hash of each firmware image and of its SBOM; devices and
///         IT teams verify a file against the registry BEFORE installing it.
/// @dev    Security design (see README for the full threat model):
///         - Only vendors approved by the registry owner can publish (access control).
///         - A (vendor, product, version) release can be written exactly once (immutability).
///         - Releases can be revoked but never re-activated or overwritten (no rollback).
///         - Offline signing uses EIP-712 + ECDSA with a per-vendor nonce, a deadline, the chain id
///           and this contract's address in the domain (no replay across time, chains or contracts).
///         - SBOM component membership is proven with a Merkle proof against an on-chain root.
///         - The contract never holds Ether and makes no external calls, so there is no
///           re-entrancy surface (compare with SimpleBank_Attack from class).
contract FirmwareRegistry is Ownable2Step, EIP712 {
    // ------------------------------------------------------------------ types

    enum VendorStatus {
        None,
        Active,
        Suspended
    }

    enum ReleaseStatus {
        None,
        Active,
        Revoked
    }

    /// @notice Result of verifying a file hash against the registry.
    enum VerifyResult {
        NotFound, // no such release is registered for this vendor/product/version
        Authentic, // hash matches an active release of an active vendor -> safe to install
        HashMismatch, // release exists but the file hash differs -> tampered or wrong file
        Revoked, // vendor revoked this release (e.g. known vulnerability) -> do NOT install
        VendorSuspended // registry owner suspended the vendor (e.g. key compromise) -> do NOT install
    }

    struct Vendor {
        string name;
        address signer; // key allowed to publish / revoke for this vendor
        VendorStatus status;
    }

    struct ReleaseInput {
        string productName;
        string version;
        bytes32 firmwareHash; // SHA-256 of the firmware image
        bytes32 sbomHash; // SHA-256 of the SBOM document (SPDX / CycloneDX JSON)
        bytes32 sbomRoot; // Merkle root over the SBOM components (see computeComponentLeaf)
        string uri; // where to download the artefact (IPFS / https); informational only
    }

    struct Release {
        uint256 vendorId;
        bytes32 firmwareHash;
        bytes32 sbomHash;
        bytes32 sbomRoot;
        string uri;
        uint64 publishedAt;
        uint64 revokedAt;
        ReleaseStatus status;
    }

    // ------------------------------------------------------------------ storage

    bytes32 public constant PUBLISH_TYPEHASH = keccak256(
        "Publish(uint256 vendorId,string productName,string version,bytes32 firmwareHash,"
        "bytes32 sbomHash,bytes32 sbomRoot,string uri,uint256 nonce,uint256 deadline)"
    );

    uint256 public vendorCount;
    mapping(uint256 vendorId => Vendor) private _vendors;
    mapping(address signer => uint256 vendorId) public vendorIdOf;

    mapping(bytes32 releaseKey => Release) private _releases;
    /// @notice vendorId => firmware hash => releaseKey (lets a device that only knows the vendor
    ///         look a hash up). Scoped per vendor so nobody can squat another vendor's hash.
    mapping(uint256 vendorId => mapping(bytes32 firmwareHash => bytes32 releaseKey)) public releaseByHash;
    /// @notice Next valid nonce for signed publications of a vendor.
    mapping(uint256 vendorId => uint256) public nonces;

    // ------------------------------------------------------------------ events

    event VendorRegistered(uint256 indexed vendorId, address indexed signer, string name);
    event VendorStatusChanged(uint256 indexed vendorId, VendorStatus status);
    event SignerRotated(uint256 indexed vendorId, address indexed oldSigner, address indexed newSigner);
    event ReleasePublished(
        bytes32 indexed releaseKey,
        uint256 indexed vendorId,
        bytes32 indexed firmwareHash,
        string productName,
        string version,
        bytes32 sbomHash,
        bytes32 sbomRoot,
        string uri
    );
    event ReleaseRevoked(bytes32 indexed releaseKey, uint256 indexed vendorId, string reason);

    // ------------------------------------------------------------------ errors

    error NotRegisteredVendor();
    error VendorNotActive();
    error UnknownVendor();
    error SignerAlreadyInUse();
    error ZeroAddress();
    error EmptyField();
    error ZeroHash();
    error ReleaseAlreadyExists();
    error HashAlreadyPublished();
    error ReleaseNotFound();
    error NotReleaseOwner();
    error AlreadyRevoked();
    error SignatureExpired();
    error InvalidSignature();

    // ------------------------------------------------------------------ constructor

    constructor(address initialOwner) Ownable(initialOwner) EIP712("FirmwareRegistry", "1") {}

    // ------------------------------------------------------------------ vendor management

    /// @notice Registry owner approves a vendor and the key it will sign with.
    function registerVendor(address signer, string calldata name) external onlyOwner returns (uint256 vendorId) {
        if (signer == address(0)) revert ZeroAddress();
        if (bytes(name).length == 0) revert EmptyField();
        if (vendorIdOf[signer] != 0) revert SignerAlreadyInUse();

        vendorId = ++vendorCount; // ids start at 1 so 0 means "not a vendor"
        _vendors[vendorId] = Vendor({name: name, signer: signer, status: VendorStatus.Active});
        vendorIdOf[signer] = vendorId;
        emit VendorRegistered(vendorId, signer, name);
    }

    /// @notice Emergency brake: every release of a suspended vendor verifies as VendorSuspended.
    function suspendVendor(uint256 vendorId) external onlyOwner {
        Vendor storage v = _vendor(vendorId);
        v.status = VendorStatus.Suspended;
        emit VendorStatusChanged(vendorId, VendorStatus.Suspended);
    }

    function reinstateVendor(uint256 vendorId) external onlyOwner {
        Vendor storage v = _vendor(vendorId);
        v.status = VendorStatus.Active;
        emit VendorStatusChanged(vendorId, VendorStatus.Active);
    }

    /// @notice A vendor moves to a new signing key (routine rotation or after a suspected leak).
    ///         Old releases stay valid because they are linked to the vendorId, not to the key.
    function rotateSigner(address newSigner) external {
        uint256 vendorId = vendorIdOf[msg.sender];
        if (vendorId == 0) revert NotRegisteredVendor();
        if (newSigner == address(0)) revert ZeroAddress();
        if (vendorIdOf[newSigner] != 0) revert SignerAlreadyInUse();

        delete vendorIdOf[msg.sender];
        vendorIdOf[newSigner] = vendorId;
        _vendors[vendorId].signer = newSigner;
        emit SignerRotated(vendorId, msg.sender, newSigner);
    }

    // ------------------------------------------------------------------ publishing

    /// @notice Vendor publishes a release directly from its signing key.
    function publishRelease(ReleaseInput calldata r) external returns (bytes32 releaseKey) {
        uint256 vendorId = vendorIdOf[msg.sender];
        if (vendorId == 0) revert NotRegisteredVendor();
        return _publish(vendorId, r);
    }

    /// @notice Anyone (e.g. a CI relayer paying the gas) submits a release that the vendor signed
    ///         off-chain with EIP-712. The vendor's key can therefore stay in an HSM / cold storage.
    function publishReleaseSigned(
        uint256 vendorId,
        ReleaseInput calldata r,
        uint256 deadline,
        bytes calldata signature
    ) external returns (bytes32 releaseKey) {
        if (block.timestamp > deadline) revert SignatureExpired();
        Vendor storage v = _vendor(vendorId);

        bytes32 digest = _publishDigest(vendorId, r, nonces[vendorId], deadline);
        address recovered = ECDSA.recover(digest, signature); // reverts on malformed / malleable sigs
        if (recovered != v.signer) revert InvalidSignature();

        nonces[vendorId]++; // consume the nonce BEFORE any state change that could be observed
        return _publish(vendorId, r);
    }

    function _publish(uint256 vendorId, ReleaseInput calldata r) private returns (bytes32 releaseKey) {
        if (_vendors[vendorId].status != VendorStatus.Active) revert VendorNotActive();
        if (bytes(r.productName).length == 0 || bytes(r.version).length == 0) revert EmptyField();
        if (r.firmwareHash == bytes32(0) || r.sbomHash == bytes32(0)) revert ZeroHash();

        releaseKey = computeReleaseKey(vendorId, r.productName, r.version);
        if (_releases[releaseKey].status != ReleaseStatus.None) revert ReleaseAlreadyExists();
        if (releaseByHash[vendorId][r.firmwareHash] != bytes32(0)) revert HashAlreadyPublished();

        _releases[releaseKey] = Release({
            vendorId: vendorId,
            firmwareHash: r.firmwareHash,
            sbomHash: r.sbomHash,
            sbomRoot: r.sbomRoot,
            uri: r.uri,
            publishedAt: uint64(block.timestamp),
            revokedAt: 0,
            status: ReleaseStatus.Active
        });
        releaseByHash[vendorId][r.firmwareHash] = releaseKey;

        emit ReleasePublished(
            releaseKey, vendorId, r.firmwareHash, r.productName, r.version, r.sbomHash, r.sbomRoot, r.uri
        );
    }

    // ------------------------------------------------------------------ revocation

    /// @notice Vendor withdraws trust from a release (e.g. a vulnerability was found). One-way.
    function revokeRelease(bytes32 releaseKey, string calldata reason) external {
        Release storage rel = _releases[releaseKey];
        if (rel.status == ReleaseStatus.None) revert ReleaseNotFound();
        if (vendorIdOf[msg.sender] != rel.vendorId) revert NotReleaseOwner();
        if (rel.status == ReleaseStatus.Revoked) revert AlreadyRevoked();

        rel.status = ReleaseStatus.Revoked;
        rel.revokedAt = uint64(block.timestamp);
        emit ReleaseRevoked(releaseKey, rel.vendorId, reason);
    }

    // ------------------------------------------------------------------ verification (read-only, free)

    /// @notice The check a device / update client runs before installing: does this file hash match
    ///         the official release (vendor, product, version)?
    function verifyFirmware(
        uint256 vendorId,
        string calldata productName,
        string calldata version,
        bytes32 firmwareHash
    ) external view returns (VerifyResult) {
        return _verify(computeReleaseKey(vendorId, productName, version), firmwareHash);
    }

    /// @notice Same check by release key (cheaper if the client already computed it).
    function verifyByKey(bytes32 releaseKey, bytes32 firmwareHash) external view returns (VerifyResult) {
        return _verify(releaseKey, firmwareHash);
    }

    /// @notice For clients that only know the vendor: is this exact hash an official release?
    function verifyByHash(uint256 vendorId, bytes32 firmwareHash) external view returns (VerifyResult, bytes32) {
        bytes32 key = releaseByHash[vendorId][firmwareHash];
        return (_verify(key, firmwareHash), key);
    }

    function _verify(bytes32 releaseKey, bytes32 firmwareHash) private view returns (VerifyResult) {
        Release storage rel = _releases[releaseKey];
        if (rel.status == ReleaseStatus.None) return VerifyResult.NotFound;
        if (rel.firmwareHash != firmwareHash) return VerifyResult.HashMismatch;
        if (_vendors[rel.vendorId].status != VendorStatus.Active) return VerifyResult.VendorSuspended;
        if (rel.status == ReleaseStatus.Revoked) return VerifyResult.Revoked;
        return VerifyResult.Authentic;
    }

    /// @notice Prove that a component (e.g. "log4j-core" 2.14.1 + its hash) is part of a release's SBOM
    ///         without downloading the whole SBOM. `proof` is a standard sorted-pair Merkle proof.
    /// @dev    The leaf is DERIVED here from the component fields instead of being supplied by the
    ///         caller. Otherwise an attacker could present an inner tree node as if it were a leaf
    ///         (second pre-image attack) and "prove" a component that is not in the SBOM.
    function verifySbomComponent(
        bytes32 releaseKey,
        string calldata componentName,
        string calldata componentVersion,
        bytes32 componentHash,
        bytes32[] calldata proof
    ) external view returns (bool) {
        Release storage rel = _releases[releaseKey];
        if (rel.status == ReleaseStatus.None) return false;
        bytes32 leaf = computeComponentLeaf(componentName, componentVersion, componentHash);
        return MerkleProof.verifyCalldata(proof, rel.sbomRoot, leaf);
    }

    // ------------------------------------------------------------------ views / helpers

    function getVendor(uint256 vendorId) external view returns (Vendor memory) {
        return _vendor(vendorId);
    }

    function getRelease(bytes32 releaseKey) external view returns (Release memory) {
        Release memory rel = _releases[releaseKey];
        if (rel.status == ReleaseStatus.None) revert ReleaseNotFound();
        return rel;
    }

    /// @notice releaseKey = keccak256(vendorId, productName, version)
    function computeReleaseKey(uint256 vendorId, string memory productName, string memory version)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(vendorId, productName, version));
    }

    /// @notice Merkle leaf for one SBOM component. Double-hashed (OpenZeppelin convention) so a
    ///         leaf can never be confused with an inner node (second pre-image protection).
    function computeComponentLeaf(string memory name, string memory version, bytes32 sha256Hash)
        public
        pure
        returns (bytes32)
    {
        return keccak256(bytes.concat(keccak256(abi.encode(name, version, sha256Hash))));
    }

    /// @notice The EIP-712 digest a vendor must sign for its next publication.
    function publishDigest(uint256 vendorId, ReleaseInput calldata r, uint256 deadline)
        external
        view
        returns (bytes32)
    {
        return _publishDigest(vendorId, r, nonces[vendorId], deadline);
    }

    function _publishDigest(uint256 vendorId, ReleaseInput calldata r, uint256 nonce, uint256 deadline)
        private
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            abi.encode(
                PUBLISH_TYPEHASH,
                vendorId,
                keccak256(bytes(r.productName)),
                keccak256(bytes(r.version)),
                r.firmwareHash,
                r.sbomHash,
                r.sbomRoot,
                keccak256(bytes(r.uri)),
                nonce,
                deadline
            )
        );
        return _hashTypedDataV4(structHash);
    }

    function _vendor(uint256 vendorId) private view returns (Vendor storage v) {
        v = _vendors[vendorId];
        if (v.status == VendorStatus.None) revert UnknownVendor();
    }
}
