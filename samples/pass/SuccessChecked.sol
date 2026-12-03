// SAMPLE ONLY, inert text
pragma solidity ^0.8.0;
contract SampleSuccessChecked {
    function verify(address signer, bytes32 digest, bytes memory sig) external view returns (bool) {
        (bool ok, bytes memory ret) = signer.staticcall(abi.encodeWithSelector(0x1626ba7e, digest, sig));
        require(ok, "call failed");
        return ret.length == 32 && bytes4(ret) == 0x1626ba7e;
    }
}
