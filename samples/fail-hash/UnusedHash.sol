// SAMPLE ONLY, inert text
pragma solidity ^0.8.0;
contract SampleUnusedHash {
    /// @param hash is documented but never read
    function isValidSignature(bytes32 hash, bytes memory sig) external pure returns (bytes4) {
        // hash is not read here
        if (sig.length == 0) { return 0xffffffff; }
        return 0x1626ba7e;
    }
}
