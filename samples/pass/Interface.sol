// SAMPLE ONLY, inert text
pragma solidity ^0.8.0;
interface ISampleSigner {
    function isValidSignature(bytes32 hash, bytes memory signature) external view returns (bytes4);
}
