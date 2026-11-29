// SAMPLE ONLY, inert text
pragma solidity ^0.8.0;
contract SamplePopsSuccess {
    function verify(address signer, bytes memory input) external view returns (bool) {
        bytes4 magic;
        assembly {
            pop(staticcall(gas(), signer, add(input, 0x20), mload(input), 0x00, 0x20))
            magic := mload(0x00)
        }
        return magic == 0x1626ba7e;
    }
}
