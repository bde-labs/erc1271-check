# ERC-1271 text check

Run `python3 -B -m erc1271_check TARGET` from this directory, with TARGET a folder of Solidity and Vyper source. The tool reads source text offline and reports ignored hash parameters and certain dropped Solidity staticcall success flags. Exit codes are 0 for no findings, 1 for findings, and 2 for an error.

This is a text heuristic, not an audit. A clean result does not mean a contract is safe. Always-valid test signers will be reported. There is no built-in suppression; scope the scan by choosing the folder. Solidity overloads with clearly incompatible elementary parameter types or private/internal visibility are excluded. Unknown parameter types remain in scope. The ABI selector does not include return types, so a different return type alone does not exclude a declaration. It does not track data flow: a hash overwritten before a later read can be missed. A success flag that is captured but never read is a miss. The success-ignored rule uses function-level text matching; an unrelated staticcall and ERC-1271 comparison can produce a finding. Vyper has no `success-ignored` rule.

The Curve (Nov 10, 2026) and Gnosis Guild Zodiac (June 2026) facts come from the factory research notes and were not re-fetched.
