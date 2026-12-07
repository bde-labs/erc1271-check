# erc1271-check

Flag ERC-1271 `isValidSignature` functions that never read the hash or drop the staticcall success flag.

[![Checks](https://github.com/bde-labs/erc1271-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/erc1271-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/erc1271-check erc1271-check CONTRACTS_DIR

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/erc1271-check
erc1271-check CONTRACTS_DIR

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/erc1271-check.git && cd erc1271-check
python3 -B -m erc1271_check samples/pass
bash check
```

Output of `python3 -B -m erc1271_check samples/pass` (exit code 0):

```text
no findings (5 files scanned)
```

Output of `python3 -B -m erc1271_check samples/fail-hash` (exit code 1):

```text
IgnoresHash.vy:4: hash-ignored-vyper: isValidSignature never reads its bytes32 hash parameter (comments and docstrings do not count)
UnnamedHash.sol:4: hash-ignored-solidity: isValidSignature leaves its bytes32 hash parameter unnamed
UnusedHash.sol:5: hash-ignored-solidity: isValidSignature never reads its bytes32 hash parameter in the function body or modifier arguments
findings: 3 (3 files scanned)
```

## Usage and limits

Run `python3 -B -m erc1271_check TARGET` from this directory, with TARGET a folder of Solidity and Vyper source. The tool reads source text offline and reports ignored hash parameters and certain dropped Solidity staticcall success flags. Exit codes are 0 for no findings, 1 for findings, and 2 for an error.

This is a text heuristic, not an audit. A clean result does not mean a contract is safe. Always-valid test signers will be reported. There is no built-in suppression; scope the scan by choosing the folder. Solidity overloads with clearly incompatible elementary parameter types or private/internal visibility are excluded. Unknown parameter types remain in scope. The ABI selector does not include return types, so a different return type alone does not exclude a declaration. It does not track data flow: a hash overwritten before a later read can be missed. A success flag that is captured but never read is a miss. The success-ignored rule uses function-level text matching; an unrelated staticcall and ERC-1271 comparison can produce a finding. Vyper has no `success-ignored` rule.

The Curve (Nov 10, 2026) and Gnosis Guild Zodiac (June 2026) facts come from the factory research notes and were not re-fetched.

## Contributing

Bug reports and rule ideas are welcome in [issues](https://github.com/bde-labs/erc1271-check/issues). Questions and usage notes go in [discussions](https://github.com/bde-labs/erc1271-check/discussions). Run `bash check` before you open a pull request; it runs the unit tests and the bundled samples.
