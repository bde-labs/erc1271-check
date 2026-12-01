// SAMPLE ONLY, inert text
pragma solidity ^0.8.0;
contract SampleDropsSuccess {
    function verify(address signer, bytes32 digest, bytes memory sig) external view returns (bool) {
        (, bytes memory ret) = signer.staticcall(abi.encodeWithSelector(0x1626ba7e, digest, sig));
        return ret.length == 32 && bytes4(ret) == IERC1271.isValidSignature.selector;
    }
}
