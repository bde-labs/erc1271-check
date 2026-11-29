# SAMPLE ONLY, inert text
expected: bytes32

@external
@view
def isValidSignature(_hash: bytes32, _sig: Bytes[65]) -> bytes4:
    if _hash == self.expected and len(_sig) > 0:
        return 0x1626ba7e
    return 0xffffffff
