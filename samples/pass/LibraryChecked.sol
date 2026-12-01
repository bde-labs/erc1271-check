// SAMPLE ONLY, inert text
pragma solidity ^0.8.0;
import "./SampleSignatureChecker.sol";
contract SampleLibraryUser {
    function verify(address signer, bytes32 digest, bytes memory sig) external view returns (bool) {
        return SignatureChecker.isValidERC1271SignatureNow(signer, digest, sig);
    }
}
