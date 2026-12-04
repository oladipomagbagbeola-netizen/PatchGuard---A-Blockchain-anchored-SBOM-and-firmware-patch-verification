// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title NaiveRegistry  --  INSECURE ON PURPOSE, for the classroom attack demo only.
/// @notice Plays the same role as `VulnerableBank` in the SimpleBank_Attack case study: it shows the
///         bug that FirmwareRegistry is designed to avoid. Do NOT deploy or reuse this contract.
/// @dev    The vendor signs `(firmwareHash, isActive)`. The signature has
///           - no nonce        -> it can be replayed any number of times
///           - no deadline     -> it never expires
///           - no domain       -> it is valid on any chain / any copy of this contract
///         so an attacker who saw the vendor's old "publish" signature can replay it AFTER the vendor
///         revoked the firmware, silently re-activating a known-vulnerable image (a rollback attack).
contract NaiveRegistry {
    address public immutable vendor;
    mapping(bytes32 firmwareHash => bool) public isActive;

    constructor(address _vendor) {
        vendor = _vendor;
    }

    function setStatusSigned(bytes32 firmwareHash, bool active, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", keccak256(abi.encodePacked(firmwareHash, active)))
        );
        require(ecrecover(digest, v, r, s) == vendor, "bad signature");
        isActive[firmwareHash] = active; // <-- overwrites state; nothing stops an old message being re-applied
    }
}
