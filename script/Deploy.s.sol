// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {FirmwareRegistry} from "../src/FirmwareRegistry.sol";

/// @notice Deploys the registry. On a local Anvil chain it also registers two demo vendors
///         (Anvil accounts #1 and #2) so the web app can be tried immediately.
///
///   anvil
///   forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast \
///       --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
contract Deploy is Script {
    // Anvil's well-known test accounts (public, worthless keys - NEVER use on a real network)
    address constant ANVIL_1 = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
    address constant ANVIL_2 = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;

    function run() external returns (FirmwareRegistry registry) {
        vm.startBroadcast();
        registry = new FirmwareRegistry(msg.sender);
        if (block.chainid == 31337) {
            registry.registerVendor(ANVIL_1, "Acme IoT");
            registry.registerVendor(ANVIL_2, "Globex Automotive");
        }
        vm.stopBroadcast();

        console.log("FirmwareRegistry deployed at:", address(registry));
        console.log("Owner:", registry.owner());
    }
}
