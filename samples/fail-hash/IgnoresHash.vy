# SAMPLE ONLY, inert text
@external
@view
def isValidSignature(_hash: bytes32, _sig: Bytes[65]) -> bytes4:
    """
    @param _hash Hash of signed object. Ignored here
    """
    # _hash is not read
    return 0x1626ba7e
