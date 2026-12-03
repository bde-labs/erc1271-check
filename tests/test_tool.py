import io
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from typing import List, Tuple
from erc1271_check.strip import strip_code
from erc1271_check.rules import Finding, classify_file
from erc1271_check.load import Snapshot, load_folder
from erc1271_check.report import render, scan
from erc1271_check.cli import main


class RulesTests(unittest.TestCase):
    def sol(self, body: str, name: str = 'hash', params: str = ', bytes calldata sig') -> List[Finding]:
        return classify_file('a.sol', 'function isValidSignature(bytes32 ' + name + params + ') external returns (bytes4) {' + body + '}')

    def vy(self, body: str) -> List[Finding]:
        return classify_file('a.vy', 'def isValidSignature(h: bytes32, s: Bytes[65]) -> bytes4:\n' + body)

    def success(self, body: str) -> List[Finding]:
        return classify_file('a.sol', 'function verify() {' + body + '}')

    def test_strip_solidity_line_comment(self) -> None:
        self.assertEqual(strip_code('x// hi\ny', 'sol'), 'x     \ny')
    def test_strip_solidity_block_comment_keeps_newlines(self) -> None:
        self.assertEqual(strip_code('a/*x\ny*/b', 'sol'), 'a   \n   b')
    def test_strip_solidity_string_contents_blanked(self) -> None:
        self.assertEqual(strip_code('"abc"', 'sol'), '"   "')
    def test_strip_solidity_comment_marker_in_string(self) -> None:
        self.assertEqual(strip_code('"//" x', 'sol'), '"  " x')
    def test_strip_solidity_unterminated_block_comment(self) -> None:
        self.assertEqual(strip_code('a/*x', 'sol'), 'a   ')
        self.assertEqual(strip_code('/*/x', 'sol'), '    ')
    def test_strip_vyper_hash_comment(self) -> None:
        self.assertEqual(strip_code('x#hi\ny', 'vy'), 'x   \ny')
    def test_strip_vyper_docstring_multiline(self) -> None:
        self.assertEqual(strip_code('"""x\ny"""', 'vy'), '""" \n """')
    def test_strip_vyper_single_quote_triple(self) -> None:
        self.assertEqual(strip_code("'''hi'''", 'vy'), "'''  '''")
    def test_strip_vyper_hash_in_string(self) -> None:
        self.assertEqual(strip_code('"#" x', 'vy'), '" " x')
    def test_strip_same_length_and_newlines(self) -> None:
        text = 'a/*\nx*/ "z"\n'
        result = strip_code(text, 'sol')
        self.assertEqual(len(result), len(text))
        self.assertEqual([i for i, c in enumerate(result) if c == '\n'], [i for i, c in enumerate(text) if c == '\n'])
    def test_many_unmatched_solidity_declarations_are_not_rescanned(self) -> None:
        source = 'function broken(\n' * 12000
        with patch('erc1271_check.rules.closing', side_effect=AssertionError('suffix scan')):
            self.assertEqual(classify_file('a.sol', source), [])

    def test_solidity_header_boundaries_respect_nested_parentheses(self) -> None:
        source = (') function abstracted() external;\n'
                  'function isValidSignature(bytes32 digest, bytes calldata sig) external '
                  'guard(foo(1; 2)) returns (bytes4) { return 0x1626ba7e; }')
        findings = classify_file('a.sol', source)
        self.assertEqual([(f.line, f.rule) for f in findings], [(2, 'hash-ignored-solidity')])

    def test_sol_hash_unnamed(self) -> None:
        self.assertIn('unnamed', self.sol('', '')[0].detail)
    def test_sol_hash_named_never_read(self) -> None:
        self.assertEqual(self.sol('return 1;')[0].rule, 'hash-ignored-solidity')
    def test_unrelated_solidity_overloads_are_not_erc1271(self) -> None:
        for second in ('uint256 expiry', 'address who', 'string memory name', 'byte sig', 'byte', 'byte[] memory sig', 'bytes32 sig', 'bytes[] memory sig'):
            source = 'function isValidSignature(bytes32 digest, ' + second + ') external returns (bool) { return true; }'
            with self.subTest(second=second):
                self.assertEqual(classify_file('a.sol', source), [])
        source = 'function isValidSignature(bytes32 digest, byte_custom sig) external returns (bytes4) { return 0x1626ba7e; }'
        self.assertEqual(classify_file('a.sol', source)[0].rule, 'hash-ignored-solidity')
        source = 'function isValidSignature(bytes32 digest, bytes memory sig) internal returns (bytes4) { return 0x1626ba7e; }'
        self.assertEqual(classify_file('a.sol', source), [])

    def test_wrong_arity_overloads_are_not_erc1271(self) -> None:
        for params in ('bytes32 digest', 'bytes32',
                       'bytes32 digest, bytes calldata sig, uint256 extra',
                       'bytes32 digest, uint256 nonce, function() external callback'):
            with self.subTest(params=params):
                source = 'function isValidSignature(' + params + ') external returns (bytes4) { return 0x1626ba7e; }'
                self.assertEqual(classify_file('a.sol', source), [])
        for params in ('bytes32 digest, bytes calldata sig', 'bytes32 digest,',
                       'bytes32 digest, function(uint256, uint256) external callback'):
            with self.subTest(params=params):
                source = 'function isValidSignature(' + params + ') external returns (bytes4) { return 0x1626ba7e; }'
                self.assertEqual(classify_file('a.sol', source)[0].rule, 'hash-ignored-solidity')

    def test_long_malformed_overload_stays_in_scope(self) -> None:
        params = 'bytes32 digest, Unknown[' + ' ' * 200000 + 'N] calldata extra, bytes calldata sig'
        source = 'function isValidSignature(' + params + ') external { return 0x1626ba7e; }'
        self.assertEqual(classify_file('a.sol', source)[0].rule, 'hash-ignored-solidity')

    def test_selector_compatible_or_uncertain_declarations_stay_in_scope(self) -> None:
        for source in ('function isValidSignature(bytes32 digest, bytes calldata sig) external returns (bytes4) { return 0x1626ba7e; }',
                       'function isValidSignature(bytes32 digest, bytes calldata sig) public returns (bool) { return true; }',
                       'function isValidSignature(bytes32 digest, Unknown sig) external { return 1; }'):
            with self.subTest(source=source):
                self.assertEqual(classify_file('a.sol', source)[0].rule, 'hash-ignored-solidity')

    def test_sol_hash_read_in_body_not_reported(self) -> None:
        self.assertEqual(self.sol('return hash;'), [])

    def test_yul_helper_is_not_a_solidity_signature(self) -> None:
        for annotation in ('', ' ("memory-safe")'):
            source = 'contract A { function outer() public { assembly' + annotation + ' { function isValidSignature(hash, sig) -> out { out := hash } } } }'
            with self.subTest(annotation=annotation):
                self.assertFalse(any(f.rule == 'hash-ignored-solidity' for f in classify_file('a.sol', source)))
        source = 'contract A { function outer() public { assembly { function isValidSignature(hash, sig) -> out { out := hash } } } function isValidSignature(bytes32, bytes calldata sig) external {} }'
        self.assertEqual([f.rule for f in classify_file('a.sol', source)].count('hash-ignored-solidity'), 1)
    def test_sol_write_only_hash_is_reported(self) -> None:
        self.assertEqual(self.sol('hash = bytes32(0); return 0x1626ba7e;')[0].rule, 'hash-ignored-solidity')
        for body in ('hash = hash;', 'return hash == bytes32(0);', 'hash += value;'):
            with self.subTest(body=body):
                self.assertEqual(self.sol(body), [])

    def test_vy_member_and_write_do_not_read_parameter(self) -> None:
        for body in ('    x: bytes32 = self.h\n', '    h = empty(bytes32)\n'):
            with self.subTest(body=body):
                self.assertEqual(self.vy(body)[0].rule, 'hash-ignored-vyper')
        self.assertEqual(self.vy('    return h == self.h\n'), [])
        self.assertEqual(self.vy('    return self.delete(h)\n'), [])

    def test_vyper_tuple_assignment_targets_are_writes(self) -> None:
        for body in ('    h, value = get_values()\n', '    value, h = get_values()\n',
                     '    (h, value) = get_values()\n',
                     '    x = call(\n        other, gas=50000\n    )\n    h, value = get_values()\n'):
            with self.subTest(body=body):
                self.assertEqual(self.vy(body)[0].rule, 'hash-ignored-vyper')
        for body in ('    h, value = get_values(h)\n', '    value, other = get_values(h)\n',
                     '    return (h, value)\n',
                     '    result = raw_call(\n        h, gas=50000\n    )\n',
                     '    result = [\n        h, gas=50000\n    ]\n'):
            with self.subTest(body=body):
                self.assertEqual(self.vy(body), [])

    def test_sol_delete_only_hash_is_reported(self) -> None:
        self.assertEqual(self.sol('delete hash; return 0x1626ba7e;')[0].rule, 'hash-ignored-solidity')
        self.assertEqual(self.sol('consume(hash); delete hash; return 0x1626ba7e;'), [])
        self.assertEqual(self.sol('delete object.hash; consume(hash);'), [])
        self.assertEqual(self.sol('predelete(hash);'), [])

    def test_sol_tuple_assignment_targets_are_writes(self) -> None:
        for body in ('(hash, sig) = decode(sig);', '(sig, hash) = decode(sig);',
                     '(, hash) = decode(sig);', '(hash,) = decode(sig);'):
            with self.subTest(body=body):
                self.assertEqual(self.sol(body)[0].rule, 'hash-ignored-solidity')
        for body in ('(hash, sig) = decode(hash);', 'consume(hash, sig);',
                     '(array[hash], sig) = decode(sig);', 'if (hash == value) {}'):
            with self.subTest(body=body):
                self.assertEqual(self.sol(body), [])

    def test_yul_assignment_targets_are_writes(self) -> None:
        for body in ('assembly { let x := 1 hash := 0 }', 'assembly { hash, x := f() }', 'assembly { x, hash := f() }'):
            with self.subTest(body=body):
                self.assertEqual(self.sol(body)[0].rule, 'hash-ignored-solidity')
        for body in ('assembly { hash := hash }', 'assembly { x, hash := f(hash) }', 'assembly { mstore(hash, 0) }'):
            with self.subTest(body=body):
                self.assertEqual(self.sol(body), [])

    def test_yul_identifier_lists_do_not_cause_quadratic_rescanning(self) -> None:
        from erc1271_check.rules import yul_write_offsets
        text = ','.join('x' for _ in range(50000))
        self.assertEqual(yul_write_offsets(text, 'hash'), set())
        self.assertEqual(len(yul_write_offsets(text + ',hash := 0', 'hash')), 1)

    def test_vyper_internal_decorator_is_not_external(self) -> None:
        for decorators in ('@internal\n', '@internal\n@view\n', '@view\n# note\n@internal\n'):
            source = decorators + 'def isValidSignature(h: bytes32, s: Bytes[65]) -> bytes4:\n    return 0x1626ba7e\n'
            with self.subTest(decorators=decorators):
                self.assertEqual(classify_file('a.vy', source), [])
        source = '@external\n@view\ndef isValidSignature(h: bytes32, s: Bytes[65]) -> bytes4:\n    return 0x1626ba7e\n'
        self.assertEqual(classify_file('a.vy', source)[0].rule, 'hash-ignored-vyper')

    def test_sol_parenthesized_delete_only_hash_is_reported(self) -> None:
        for expression in ('delete (hash);', 'delete (( hash ));'):
            with self.subTest(expression=expression):
                self.assertEqual(self.sol(expression + ' return 0x1626ba7e;')[0].rule, 'hash-ignored-solidity')
        self.assertEqual(self.sol('consume(hash); delete (hash);'), [])
        self.assertEqual(self.sol('delete (hash + other);'), [])

    def test_sol_body_member_and_named_label_do_not_read_parameter(self) -> None:
        for body in ('return request . hash;', 'helper({hash: other});'):
            with self.subTest(body=body):
                self.assertEqual(self.sol(body)[0].rule, 'hash-ignored-solidity')
    def test_sol_body_ternary_and_named_value_read_parameter(self) -> None:
        for body in ('return ok ? hash : other;', 'helper({hash: hash});'):
            with self.subTest(body=body):
                self.assertEqual(self.sol(body), [])
    def test_sol_hash_read_in_modifier_not_reported(self) -> None:
        source = 'function isValidSignature(bytes32 digest, bytes calldata signature) external view validSignature(digest, signature) returns (bytes4) { return 0x1626ba7e; }'
        self.assertEqual(classify_file('a.sol', source), [])
    def test_sol_hash_only_in_modifier_comment_reported(self) -> None:
        source = 'function isValidSignature(bytes32 digest, bytes calldata sig) validSignature(/* digest */ other) returns (bytes4) { return 0x1626ba7e; }'
        self.assertEqual(classify_file('a.sol', source)[0].rule, 'hash-ignored-solidity')
    def test_sol_member_name_in_modifier_is_not_hash_read(self) -> None:
        source = 'function isValidSignature(bytes32 digest, bytes calldata sig) validSignature(config . digest) returns (bytes4) { return 0x1626ba7e; }'
        self.assertEqual(classify_file('a.sol', source)[0].rule, 'hash-ignored-solidity')
    def test_sol_named_argument_label_is_not_hash_read(self) -> None:
        source = 'function isValidSignature(bytes32 digest, bytes calldata sig) validSignature(helper({digest: bytes32(0)})) returns (bytes4) { return 0x1626ba7e; }'
        self.assertEqual(classify_file('a.sol', source)[0].rule, 'hash-ignored-solidity')
    def test_sol_hash_in_ternary_in_modifier_is_a_read(self) -> None:
        source = 'function isValidSignature(bytes32 digest, bytes calldata sig) validSignature(ok ? digest : other) returns (bytes4) { return 0x1626ba7e; }'
        self.assertEqual(classify_file('a.sol', source), [])
    def test_sol_hash_in_returns_or_override_is_not_a_read(self) -> None:
        source = 'function isValidSignature(bytes32 digest, bytes calldata sig) override(digest) returns (bytes32 digest) { return 0x1626ba7e; }'
        self.assertEqual(classify_file('a.sol', source)[0].rule, 'hash-ignored-solidity')
    def test_sol_hash_only_in_comment_reported(self) -> None:
        self.assertEqual(len(self.sol('// hash\nreturn 1;')), 1)
    def test_sol_hash_only_in_string_reported(self) -> None:
        self.assertEqual(len(self.sol('"hash";')), 1)
    def test_sol_hash_prefix_identifier_not_a_read(self) -> None:
        self.assertEqual(len(self.sol('return hash;', 'h')), 1)
    def test_sol_interface_declaration_not_reported(self) -> None:
        self.assertEqual(classify_file('a.sol', 'function isValidSignature(bytes32 h) external;'), [])
    def test_sol_first_param_not_bytes32_skipped(self) -> None:
        self.assertEqual(classify_file('a.sol', 'function isValidSignature(bytes h) {}'), [])
        self.assertEqual(classify_file('a.sol', 'function isValidSignature(byte h, bytes calldata s) external {}'), [])
    def test_sol_value_type_and_mapping_key_label(self) -> None:
        prefix = 'type Digest is bytes32; function isValidSignature(Digest digest, bytes calldata sig) external {'
        self.assertEqual(classify_file('a.sol', prefix + 'return 0x1626ba7e; }')[0].rule, 'hash-ignored-solidity')
        self.assertEqual(classify_file('a.sol', prefix + 'return Digest.unwrap(digest); }'), [])
        label = 'mapping(bytes32 digest => uint value) storage m = state;'
        self.assertEqual(classify_file('a.sol', prefix + label + 'return 0x1626ba7e; }')[0].rule, 'hash-ignored-solidity')
        self.assertEqual(classify_file('a.sol', prefix + label + 'return Digest.unwrap(digest); }'), [])
        self.assertEqual(classify_file('a.sol', 'function isValidSignature(Other digest, bytes calldata sig) external {}')[0].rule, 'hash-ignored-solidity')

    def test_sol_returns_clause_before_body(self) -> None:
        self.assertEqual(len(self.sol('')), 1)
    def test_sol_two_functions_judged_separately(self) -> None:
        self.assertEqual(len(classify_file('a.sol', 'function isValidSignature(bytes32 h, bytes calldata s) {h;} function isValidSignature(bytes32 h, bytes calldata s) {}')), 1)
    def test_sol_other_function_name_not_checked(self) -> None:
        self.assertEqual(classify_file('a.sol', 'function other(bytes32 h) {}'), [])
    def test_vy_hash_only_in_docstring_reported(self) -> None:
        self.assertEqual(len(self.vy('    """h"""\n')), 1)
    def test_vy_hash_only_in_comment_reported(self) -> None:
        self.assertEqual(len(self.vy('    # h\n    pass\n')), 1)
    def test_vy_hash_read_not_reported(self) -> None:
        self.assertEqual(self.vy('    return h\n'), [])
    def test_vyper_implicit_join_keeps_dedented_hash_reads(self) -> None:
        for opening, closing in (('(', ')'), ('[', ']'), ('{', '}')):
            source = '@external\ndef isValidSignature(h: bytes32, s: Bytes[65]) -> bytes4:\n    value = ' + opening + '\nh\n    ' + closing + '\n    return 0x1626ba7e\n'
            with self.subTest(opening=opening):
                self.assertEqual(classify_file('a.vy', source), [])

    def test_vyper_unclosed_join_does_not_take_later_hash(self) -> None:
        source = '@external\ndef isValidSignature(h: bytes32, s: Bytes[65]) -> bytes4:\n    value = (\ndef later():\n    return h\n'
        self.assertEqual(classify_file('a.vy', source)[0].rule, 'hash-ignored-vyper')

    def test_vy_interface_declaration_skipped(self) -> None:
        source = 'interface Signer:\n    def isValidSignature(hash: bytes32, sig: Bytes[65]) -> bytes4: view\n'
        self.assertEqual(classify_file('a.vy', source), [])
    def test_vy_after_interface_is_still_checked(self) -> None:
        source = 'interface Signer:\n    def isValidSignature(h: bytes32) -> bytes4: view\n\ndef isValidSignature(h: bytes32):\n    pass\n'
        findings = classify_file('a.vy', source)
        self.assertEqual([(f.line, f.rule) for f in findings], [(4, 'hash-ignored-vyper')])
    def test_vy_multiline_signature(self) -> None:
        self.assertEqual(len(classify_file('a.vy', 'def isValidSignature(\n h: bytes32,\n s: Bytes[65]) -> bytes4:\n  pass\n')), 1)
    def test_vy_first_param_not_bytes32_skipped(self) -> None:
        self.assertEqual(classify_file('a.vy', 'def isValidSignature(h: uint256):\n  pass\n'), [])
    def test_vy_body_ends_at_dedent(self) -> None:
        self.assertEqual(len(self.vy('    pass\nother = h\n')), 1)
    def test_vy_name_used_after_dedent_does_not_count(self) -> None:
        self.assertEqual(len(self.vy('    pass\ndef other():\n    return h\n')), 1)
    def test_vy_decorators_ignored(self) -> None:
        self.assertEqual(len(classify_file('a.vy', '@external\ndef isValidSignature(h: bytes32):\n    pass\n')), 1)
    def test_success_empty_tuple_slot_reported(self) -> None:
        self.assertEqual(len(self.success('(, bytes r) = x.staticcall(y); 0x1626ba7e;')), 1)
    def test_unrelated_high_level_signature_comparison(self) -> None:
        prefix = 'interface IERC1271 { function isValidSignature(bytes32 h, bytes calldata s) external view returns (bytes4); }\n'
        body = '(, bytes memory r) = helper.staticcall(data); if (IERC1271(signer).isValidSignature(hash, sig) == 0x1626ba7e) {}'
        def check(value: str) -> List[Finding]:
            return classify_file('a.sol', prefix + 'function verify() {' + value + '}')
        self.assertEqual(check(body), [])
        # Missing or shadowed type names are not proof of a high-level call.
        self.assertEqual(len(self.success(body)), 1)
        self.assertEqual(len(check(body.replace('IERC1271(', 'fakeIERC1271('))), 1)
        self.assertEqual(len(check(body.replace('IERC1271(', 'ierc1271('))), 1)
        self.assertEqual(len(check(body + ' consume(r);')), 1)
        self.assertEqual(len(check(body.replace('if (', 'if (checkReturnData() && '))), 1)
        self.assertEqual(len(check(body + ' assembly { pop(1) }')), 1)
        self.assertEqual(len(check(body + ' x.staticcall(data);')), 1)
        self.assertEqual(len(check(body + ' x.staticcall{gas: 10000}(data);')), 1)
        self.assertEqual(len(check(body + ' 0x1626ba7e;')), 1)

    def test_nested_yul_call_is_not_reported_twice(self) -> None:
        source = 'contract A { function outer() public { assembly { function inner() { pop(staticcall(gas(), 0, 0, 0, 0, 0)) let x := 0x1626ba7e } } } }'
        found = classify_file('a.sol', source)
        self.assertEqual([f.rule for f in found], ['success-ignored'])

    def test_distinct_nested_yul_calls_on_one_line_are_retained(self) -> None:
        source = 'contract A { function outer() public { assembly { function a() { pop(staticcall(x)) let x := 0x1626ba7e } function b() { pop(staticcall(y)) let y := 0x1626ba7e } } } }'
        found = classify_file('a.sol', source)
        self.assertEqual([f.rule for f in found], ['success-ignored', 'success-ignored'])

    def test_all_discarded_staticcalls_reported_in_one_function(self) -> None:
        source = ('function verify() {\n'
                  '(, bytes memory a) = x.staticcall(data);\n'
                  '(, bytes memory b) = y.staticcall(data);\n'
                  'assembly { pop(staticcall(gas(), 0, 0, 0, 0, 0)) }\n'
                  'return 0x1626ba7e; }')
        found = classify_file('a.sol', source)
        self.assertEqual([(f.rule, f.line) for f in found], [('success-ignored', 2), ('success-ignored', 3), ('success-ignored', 4)])

    def test_success_checked_in_other_solidity_bodies(self) -> None:
        body = '(, bytes memory r) = signer.staticcall(data); require(bytes4(r) == 0x1626ba7e);'
        for declaration in ('function() external', 'function () external payable',
                            'fallback() external', 'receive() external payable',
                            'constructor()', 'modifier guard', 'modifier guard(uint x)',
                            'modifier guard virtual'):
            with self.subTest(declaration=declaration):
                source = 'contract A { ' + declaration + ' { ' + body + ' } }'
                found = classify_file('A.sol', source)
                self.assertEqual([f.rule for f in found], ['success-ignored'])
        source = 'contract A { function() external cb; function() external; function verify(function() external f) external { ' + body + ' } }'
        self.assertEqual([f.rule for f in classify_file('A.sol', source)], ['success-ignored'])

    def test_success_staticcall_with_options(self) -> None:
        body = '(, bytes memory r) = signer.staticcall{gas: 30000}(data); return bytes4(r) == 0x1626ba7e;'
        self.assertEqual(self.success(body)[0].rule, 'success-ignored')
        body = '(, bytes memory r) = signer.staticcall{gas: maxGas(30000)}(data); return bytes4(r) == 0x1626ba7e;'
        self.assertEqual(self.success(body)[0].rule, 'success-ignored')
        long_options = '(, bytes memory r) = signer.staticcall{gas:' + ' ' * 5000 + '30000}(data); return bytes4(r) == 0x1626ba7e;'
        self.assertEqual(self.success(long_options)[0].rule, 'success-ignored')
        self.assertEqual(self.success('(bool ok, bytes memory r) = signer.staticcall{gas: 30000}(data); require(ok); return bytes4(r) == 0x1626ba7e;'), [])

    def test_success_pop_staticcall_reported(self) -> None:
        self.assertEqual(len(self.success('pop(staticcall(x)) 0x1626ba7e')), 1)
    def test_success_with_selector_form_reported(self) -> None:
        self.assertEqual(len(self.success('(, bytes r) = x.staticcall(y); IERC1271.isValidSignature.selector;')), 1)
    def test_success_captured_and_required_not_reported(self) -> None:
        self.assertEqual(self.success('(bool ok, bytes r) = x.staticcall(y); require(ok); 0x1626ba7e;'), [])
    def test_success_no_magic_not_reported(self) -> None:
        self.assertEqual(self.success('pop(staticcall(x));'), [])
    def test_success_no_staticcall_not_reported(self) -> None:
        self.assertEqual(self.success('0x1626ba7e;'), [])
    def test_success_signature_checker_not_reported(self) -> None:
        self.assertEqual(self.success('SignatureChecker.isValidERC1271SignatureNow(x);'), [])
    def test_success_in_comment_not_reported(self) -> None:
        self.assertEqual(self.success('// pop(staticcall(x)) 0x1626ba7e\n'), [])
    def test_success_line_is_start_of_form(self) -> None:
        self.assertEqual(self.success('\n\n pop(staticcall(x)) 0x1626ba7e')[0].line, 3)
    def test_success_judged_per_function(self) -> None:
        self.assertEqual(classify_file('a.sol', 'function a(){pop(staticcall(x));} function b(){0x1626ba7e;}'), [])
    def test_success_vyper_not_checked(self) -> None:
        self.assertEqual(classify_file('a.vy', 'def x():\n  pop(staticcall(x))\n  0x1626ba7e\n'), [])


class Entry:
    def __init__(self, name: str, directory: bool = False) -> None:
        self.name = name
        self.directory = directory
    def is_dir(self, follow_symlinks: bool = True) -> bool:
        return self.directory
    def is_file(self, follow_symlinks: bool = True) -> bool:
        return not self.directory


class Entries:
    def __init__(self, entries: List[Entry]) -> None:
        self.entries = entries
    def __enter__(self) -> List[Entry]:
        return self.entries
    def __exit__(self, *args: object) -> None:
        pass


class LoadingTests(unittest.TestCase):
    def load(self, entries: List[Entry], data: bytes = b'x', links: Tuple[str, ...] = ()) -> Snapshot:
        def listing(path: str) -> Entries:
            return Entries(entries if path == 'root' else [Entry('inside.sol')])
        with patch('erc1271_check.load.os.scandir', side_effect=listing):
            return load_folder('root', lambda path: path.endswith(links) if links else False, lambda path: data)
    def test_load_suffix_case_insensitive(self) -> None:
        self.assertEqual(len(self.load([Entry('A.SOL'), Entry('b.VY')]).files), 2)
    def test_load_other_suffix_not_scanned(self) -> None:
        self.assertEqual(self.load([Entry('a.txt')]).files, [])
    def test_load_skips_node_modules(self) -> None:
        self.assertEqual(self.load([Entry('node_modules', True)]).files, [])
    def test_load_skips_dot_dirs(self) -> None:
        self.assertEqual(self.load([Entry('.hidden', True)]).files, [])
    def test_load_enters_lib(self) -> None:
        self.assertEqual(self.load([Entry('lib', True)]).files[0][0], 'lib/inside.sol')
    def test_load_symlink_file_not_read(self) -> None:
        self.assertEqual(self.load([Entry('a.sol')], links=('a.sol',)).files, [])
    def test_load_symlink_dir_not_entered(self) -> None:
        self.assertEqual(self.load([Entry('lib', True)], links=('lib',)).files, [])
    def test_load_bom_removed(self) -> None:
        self.assertEqual(self.load([Entry('a.sol')], b'\xef\xbb\xbfx').files[0][1], 'x')
    def test_load_not_utf8_note(self) -> None:
        self.assertEqual(self.load([Entry('a.sol')], b'\xff').notes[0].rule, 'not-utf8')
    def test_load_too_large_note(self) -> None:
        self.assertEqual(self.load([Entry('a.sol')], b'x' * 1048577).notes[0].rule, 'too-large')
    def test_load_exactly_1048576_bytes_is_read(self) -> None:
        self.assertEqual(len(self.load([Entry('a.sol')], b'x' * 1048576).files[0][1]), 1048576)
    def test_load_read_oserror(self) -> None:
        with patch('erc1271_check.load.os.scandir', return_value=Entries([Entry('a.sol')])):
            def fail(path: str) -> bytes:
                raise OSError('failed')
            with self.assertRaises(OSError):
                load_folder('root', lambda path: False, fail)


class ReportTests(unittest.TestCase):
    def test_render_no_findings(self) -> None:
        self.assertEqual(render([], 2), ('no findings (2 files scanned)\n', 0))
    def test_render_findings_and_summary(self) -> None:
        self.assertEqual(render([Finding('a', 3, 'too-large', 'detail')], 1), ('a:3: too-large: detail\nfindings: 1 (1 files scanned)\n', 1))
    def test_sort_order(self) -> None:
        notes = [Finding('b', 1, 'success-ignored', 'x'), Finding('a', 1, 'success-ignored', 'x'), Finding('a', 1, 'too-large', 'x')]
        self.assertEqual([f.rule for f in scan(Snapshot([], notes))], ['too-large', 'success-ignored', 'success-ignored'])
    def test_path_with_control_char_escaped(self) -> None:
        self.assertIn('a\\nb:0:', render([Finding('a\nb', 0, 'too-large', 'x')], 1)[0])
    def test_render_never_prints_source_text(self) -> None:
        snapshot = Snapshot([('a.sol', 'function isValidSignature(bytes32 h) { secret; }')], [])
        self.assertNotIn('secret', render(scan(snapshot), 1)[0])


class CliTests(unittest.TestCase):
    def run_cli(self, args: List[str]) -> Tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = main(args, out, err)
        return code, out.getvalue(), err.getvalue()
    def test_cli_pass_exit_0(self) -> None:
        self.assertEqual(self.run_cli(['samples/pass']), (0, 'no findings (5 files scanned)\n', ''))
    def test_cli_fail_hash_exit_1(self) -> None:
        expected = 'IgnoresHash.vy:4: hash-ignored-vyper: isValidSignature never reads its bytes32 hash parameter (comments and docstrings do not count)\nUnnamedHash.sol:4: hash-ignored-solidity: isValidSignature leaves its bytes32 hash parameter unnamed\nUnusedHash.sol:5: hash-ignored-solidity: isValidSignature never reads its bytes32 hash parameter in the function body or modifier arguments\nfindings: 3 (3 files scanned)\n'
        self.assertEqual(self.run_cli(['samples/fail-hash']), (1, expected, ''))
    def test_cli_fail_success_exit_1(self) -> None:
        detail = 'success-ignored: staticcall success flag is dropped while the return value is compared with the ERC-1271 magic value\n'
        self.assertEqual(self.run_cli(['samples/fail-success']), (1, 'DropsSuccess.sol:5: ' + detail + 'PopsSuccess.sol:7: ' + detail + 'findings: 2 (2 files scanned)\n', ''))
    def test_cli_reports_only_scanned_files(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'ok.sol').write_text('contract Safe {}', encoding='utf-8')
            (root / 'large.sol').write_bytes(b'x' * 1048577)
            (root / 'invalid.vy').write_bytes(b'\xff')
            code, out, err = self.run_cli([folder])
        self.assertEqual(code, 1)
        self.assertEqual(err, '')
        self.assertIn('large.sol:0: too-large:', out)
        self.assertIn('invalid.vy:0: not-utf8:', out)
        self.assertTrue(out.endswith('findings: 2 (1 files scanned)\n'))

    def test_cli_no_args(self) -> None:
        self.assertEqual(self.run_cli([])[0], 2)
    def test_cli_two_targets(self) -> None:
        self.assertEqual(self.run_cli(['a', 'b'])[0], 2)
    def test_cli_dash_target(self) -> None:
        self.assertEqual(self.run_cli(['-x'])[0], 2)
    def test_cli_missing_target(self) -> None:
        self.assertEqual(self.run_cli(['missing-target'])[0], 2)
    def test_cli_target_is_file(self) -> None:
        self.assertEqual(self.run_cli(['samples/pass/HashChecked.sol'])[0], 2)
    def test_cli_empty_stdout_on_error(self) -> None:
        code, out, err = self.run_cli([])
        self.assertEqual((code, out), (2, ''))
        self.assertTrue(err.startswith('error: ') and err.count('\n') == 1)
    def test_cli_oserror_exit_2(self) -> None:
        with patch('erc1271_check.cli.load_folder', side_effect=OSError('failure')):
            code, out, err = self.run_cli(['samples/pass'])
        self.assertEqual((code, out), (2, ''))
        self.assertTrue(err.startswith('error: ') and err.count('\n') == 1)
