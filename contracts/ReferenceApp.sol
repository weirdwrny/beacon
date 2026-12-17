// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ReferenceApp {
    error ZeroInput();

    function run(uint256 input) external pure returns (uint256) {
        if (input == 0) revert ZeroInput();
        return input;
    }

    function ping() external pure returns (bool) {
        return true;
    }
}
