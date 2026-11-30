// SAMPLE ONLY, inert text
pragma solidity ^0.8.0;
contract SampleHashChecked {
    bytes32 private expected;
    function isValidSignature(bytes32 digest, bytes memory sig) external view returns (bytes4) {
        if (digest == expected && sig.length > 0) {
            return 0x1626ba7e;
        }
        return 0xffffffff;
    }
}
