import re
from array import array
from bisect import bisect_left, bisect_right
from typing import List, NamedTuple, Optional


class Finding(NamedTuple):
    path: str
    line: int
    rule: str
    detail: str


def whole(name: str) -> str:
    return r'(?<![A-Za-z0-9_$])' + re.escape(name) + r'(?![A-Za-z0-9_$])'


def tuple_write_offsets(text: str, name: str) -> set:
    """Find flat Solidity tuple targets made only of bare identifiers."""
    result = set()
    for target in re.finditer(r'\([^()]*\)[ \t\r\n]*=(?!=|>)', text):
        inside = target.group().split(')', 1)[0][1:]
        parts = inside.split(',')
        if len(parts) < 2 or any(part.strip() and not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*', part.strip()) for part in parts):
            continue
        for reference in re.finditer(whole(name), inside):
            result.add(target.start() + 1 + reference.start())
    return result


def vyper_tuple_write_offsets(text: str, name: str) -> set:
    """Find flat tuple assignment targets without treating their RHS as writes."""
    result = tuple_write_offsets(text, name)
    identifier = r'[A-Za-z_][A-Za-z0-9_]*'
    pattern = r'(?m)^[ \t]*(' + identifier + r'(?:[ \t]*,[ \t]*' + identifier + r')+)[ \t]*=(?!=|>)'
    stack = []
    cursor = 0
    pairs = {')': '(', ']': '[', '}': '{'}
    for target in re.finditer(pattern, text):
        for char in text[cursor:target.start(1)]:
            if char in '([{':
                stack.append(char)
            elif char in pairs:
                if stack and stack[-1] == pairs[char]:
                    stack.pop()
                else:
                    stack.append('?')
        cursor = target.start(1)
        if stack:
            continue
        for reference in re.finditer(whole(name), target.group(1)):
            result.add(target.start(1) + reference.start())
    return result


def yul_write_offsets(text: str, name: str) -> set:
    """Recognize only flat bare-identifier targets before Yul assignments."""
    result = set()
    pending = []  # type: List[int]
    have_target = False
    comma = False
    previous = ''
    tokens = re.finditer(r'[A-Za-z_$][A-Za-z0-9_$]*|:=|,|[^\s]', text)
    for token in tokens:
        word = token.group()
        if re.match(r'\A[A-Za-z_$][A-Za-z0-9_$]*\Z', word):
            if not (have_target and comma):
                pending = []
            have_target = previous != '.'
            comma = False
            if have_target and word == name:
                pending.append(token.start())
        elif word == ',' and have_target and not comma:
            comma = True
        elif word == ':=' and have_target and not comma:
            result.update(pending)
            pending = []
            have_target = comma = False
        else:
            pending = []
            have_target = comma = False
        previous = word
    return result


def mapping_key_label_offsets(text: str, name: str) -> set:
    """Find identifiers used as mapping key types or labels, not expressions."""
    tokens = list(re.finditer(r'[A-Za-z_$][A-Za-z0-9_$]*|=>|[^\s]', text))
    stack = []
    result = set()
    for i, token in enumerate(tokens):
        value = token.group()
        if value == '(':
            stack.append(i > 0 and tokens[i - 1].group() == 'mapping')
        elif value == ')':
            if stack:
                stack.pop()
        elif (value == name and stack and stack[-1] and i + 1 < len(tokens)
              and tokens[i + 1].group() == '=>'):
            result.add(token.start())
    return result


def reads_identifier(text: str, name: str, solidity: bool = False) -> bool:
    tuple_writes = (tuple_write_offsets(text, name) | yul_write_offsets(text, name) | mapping_key_label_offsets(text, name)) if solidity else vyper_tuple_write_offsets(text, name)
    for reference in re.finditer(whole(name), text):
        before = reference.start() - 1
        while before >= 0 and text[before] in ' \t\r\n':
            before -= 1
        after = reference.end()
        while after < len(text) and text[after] in ' \t\r\n':
            after += 1
        named_label = (before >= 0 and text[before] in '{,' and
                       after < len(text) and text[after] == ':')
        # `delete h` and `delete ((h))` clear h without reading it. Only
        # recognize parenthesized forms with no other expression inside.
        original_before = before
        openings = 0
        while before >= 0 and text[before] == '(':
            openings += 1
            before -= 1
            while before >= 0 and text[before] in ' \t\r\n':
                before -= 1
        word_end = before + 1
        while before >= 0 and (text[before].isalnum() or text[before] in '_$'):
            before -= 1
        word = text[before + 1:word_end]
        while before >= 0 and text[before] in ' \t\r\n':
            before -= 1
        deleted = solidity and word == 'delete' and (before < 0 or text[before] != '.')
        close = after
        for _ in range(openings):
            if close >= len(text) or text[close] != ')':
                deleted = False
                break
            close += 1
            while close < len(text) and text[close] in ' \t\r\n':
                close += 1
        before = original_before
        # A plain assignment only writes the parameter. Equality tests and
        # compound assignments still read its current value.
        write_only = (after < len(text) and text[after] == '=' and
                      (after + 1 == len(text) or text[after + 1] not in '=>'))
        if (before < 0 or text[before] != '.') and not named_label and not write_only and not deleted and reference.start() not in tuple_writes:
            return True
    return False


def closing(text: str, start: int, left: str, right: str) -> Optional[int]:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == left:
            depth += 1
        elif text[i] == right:
            depth -= 1
            if depth == 0:
                return i
    return None


def modifier_reads_hash(header: str, name: str) -> bool:
    """Check modifier arguments, excluding returns and override declarations."""
    pattern = re.compile(r'(?<![A-Za-z0-9_$])([A-Za-z_$][A-Za-z0-9_$]*)[ \t\r\n]*\(')
    offset = 0
    while True:
        match = pattern.search(header, offset)
        if not match:
            return False
        end = closing(header, match.end() - 1, '(', ')')
        if end is None:
            return False
        if match.group(1) not in ('returns', 'override'):
            args = header[match.end():end]
            if reads_identifier(args, name, solidity=True):
                return True
        offset = end + 1


def obviously_unrelated_staticcall(body: str, source: str) -> bool:
    """Prove one narrow unrelated-call form; keep all other cases flagged."""
    # A same-named helper can observe returndata. Only trust an inline
    # interface declaration when the identifier occurs exactly twice: its
    # declaration and the cast in this function.
    if (not re.search(whole('interface') + r'[ \t\r\n]+' + whole('IERC1271') + r'[ \t\r\n]*\{', source)
            or len(re.findall(whole('IERC1271'), source)) != 2):
        return False
    if re.search(whole('assembly'), body) or len(re.findall(whole('staticcall'), body)) != 1:
        return False
    if len(re.findall(r'(?<![0-9A-Za-z_])0x1626ba7e(?![0-9A-Za-z_])', body, re.I)) != 1:
        return False
    if re.search(r'IERC1271[ \t\r\n]*\.[ \t\r\n]*isValidSignature[ \t\r\n]*\.[ \t\r\n]*selector', body):
        return False
    # Require an ordinary high-level call and capture the result variable from
    # a simple discarded-success low-level call. Exclude Yul and complex call
    # expressions: their memory effects or aliases need manual review.
    identifier = r'[A-Za-z_$][A-Za-z0-9_$]*'
    low = re.search(r'\([ \t\r\n]*,[ \t\r\n]*bytes[ \t\r\n]+memory[ \t\r\n]+(' + identifier +
                    r')[ \t\r\n]*\)[ \t\r\n]*=[ \t\r\n]*' + identifier +
                    r'[ \t\r\n]*\.[ \t\r\n]*staticcall[ \t\r\n]*\([ \t\r\n]*' + identifier + r'[ \t\r\n]*\)', body)
    if not low:
        return False
    result_name = low.group(1)
    remainder = body[:low.start()] + (' ' * (low.end() - low.start())) + body[low.end():]
    if re.search(whole(result_name), remainder):
        return False
    call = (whole('IERC1271') + r'[ \t\r\n]*\([ \t\r\n]*' + identifier + r'[ \t\r\n]*\)'
            r'[ \t\r\n]*\.[ \t\r\n]*isValidSignature[ \t\r\n]*\([ \t\r\n]*' +
            identifier + r'[ \t\r\n]*,[ \t\r\n]*' + identifier + r'[ \t\r\n]*\)')
    comparison = call + r'[ \t\r\n]*==[ \t\r\n]*(?i:0x1626ba7e)(?![0-9A-Za-z_])'
    # Other statements may inspect EVM return data without naming the local
    # result. Only prove the two minimal complete function bodies below.
    if not re.fullmatch(r'\{[ \t\r\n]*', body[:low.start()]):
        return False
    tail = body[low.end():]
    return bool(re.fullmatch(r'[ \t\r\n]*;[ \t\r\n]*return[ \t\r\n]+' + comparison +
                             r'[ \t\r\n]*;[ \t\r\n]*\}', tail) or
                re.fullmatch(r'[ \t\r\n]*;[ \t\r\n]*if[ \t\r\n]*\([ \t\r\n]*' + comparison +
                             r'[ \t\r\n]*\)[ \t\r\n]*\{[ \t\r\n]*\}[ \t\r\n]*\}', tail))


def explicitly_unrelated_signature(params: str, header: str) -> bool:
    """Skip only declarations that cannot expose the ERC-1271 selector."""
    # Missing or complex syntax stays in scope: this is a text heuristic.
    if re.search(whole('private') + '|' + whole('internal'), header):
        return True
    pieces = params.split(',')
    if len(pieces) != 2:
        # Count only simple declarations. Complex parameter syntax stays in
        # scope because commas may occur inside nested function types.
        def simple_declaration(piece: str) -> bool:
            words = piece.split()
            if not 1 <= len(words) <= 3:
                return False
            if not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$.]*(?:\[[0-9]*\])*', words[0]):
                return False
            if len(words) == 3 and words[1] not in ('memory', 'calldata', 'storage'):
                return False
            return len(words) == 1 or bool(re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*', words[-1]))
        if all(simple_declaration(piece) for piece in pieces):
            return True
        if len(pieces) < 2:
            return False
    second = pieces[1].strip()
    # Solidity elementary types other than dynamic bytes cannot have the
    # same ABI selector as isValidSignature(bytes32,bytes).
    if re.match(r'(?:bool|address|string|u?int(?:[0-9]+)?|byte|bytes[0-9]+)(?:[ \t\r\n\[]|$)', second):
        return True
    if re.match(r'bytes[ \t\r\n]*\[', second):
        return True
    return False


def check_solidity(path: str, stripped: str) -> List[Finding]:
    findings: List[Finding] = []
    seen_success_offsets = set()
    newlines = [m.start() for m in re.finditer('\n', stripped)]
    # Index matching delimiters once. Malformed input can contain thousands of
    # unmatched declarations, so rescanning each remaining suffix is quadratic.
    parens, braces = [], []
    paren_ends, brace_ends, boundaries = {}, {}, {}
    depths = array('i', [0])
    depth = 0
    for i, char in enumerate(stripped):
        if char in ';{':
            boundaries.setdefault(depth, []).append(i)
        if char == '(':
            parens.append(i)
            depth += 1
        elif char == ')':
            if parens:
                paren_ends[parens.pop()] = i
            depth -= 1
        elif char == '{':
            braces.append(i)
        elif char == '}' and braces:
            brace_ends[braces.pop()] = i
        depths.append(depth)
    assembly_ranges = []
    for assembly in re.finditer(whole('assembly') + r'[ \t\r\n]*(?:\([^()]*\)[ \t\r\n]*)?\{', stripped):
        start = assembly.end() - 1
        stop = brace_ends.get(start)
        if stop is not None:
            if assembly_ranges and start <= assembly_ranges[-1][1]:
                assembly_ranges[-1] = (assembly_ranges[-1][0], max(assembly_ranges[-1][1], stop))
            else:
                assembly_ranges.append((start, stop))
    assembly_starts = [start for start, _ in assembly_ranges]
    ident = r'[A-Za-z_$][A-Za-z0-9_$]*'
    space = r'[ \t\r\n]*'
    pattern = (whole('function') + r'(?:[ \t\r\n]+(' + ident + r'))?' + space + r'\(' + '|'
               + r'(?:' + whole('fallback') + '|' + whole('receive') + '|'
               + whole('constructor') + ')' + space + r'\(' + '|'
               + whole('modifier') + r'[ \t\r\n]+' + ident + space
               + r'(?:\(|(?=\{|virtual\b|override\b))')
    for match in re.finditer(pattern, stripped):
        end = (paren_ends.get(match.end() - 1) if match.group().endswith('(')
               else match.end() - 1)
        if end is None:
            continue
        candidates = boundaries.get(depths[end + 1], ())
        boundary = bisect_left(candidates, end + 1)
        if boundary == len(candidates):
            continue
        start = candidates[boundary]
        if stripped[start] == ';':
            continue
        stop = brace_ends.get(start)
        if stop is None:
            continue
        body = stripped[start:stop + 1]
        line = 1 + bisect_left(newlines, match.start())
        assembly_index = bisect_right(assembly_starts, match.start()) - 1
        in_assembly = assembly_index >= 0 and match.start() < assembly_ranges[assembly_index][1]
        if (not in_assembly and match.group(1) == 'isValidSignature' and
                not explicitly_unrelated_signature(stripped[match.end():end], stripped[end + 1:start])):
            words = stripped[match.end():end].split(',')[0].split()
            if (words and len(words) <= 2 and re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*', words[0])
                    and (words[0] == 'bytes32' or not re.fullmatch(r'(?:bool|address|string|byte|bytes|bytes[0-9]+|u?int(?:[0-9]+)?)', words[0]))):
                if len(words) == 1:
                    findings.append(Finding(path, line, 'hash-ignored-solidity', 'isValidSignature leaves its bytes32 hash parameter unnamed'))
                elif not reads_identifier(body, words[1], solidity=True) and not modifier_reads_hash(stripped[end + 1:start], words[1]):
                    findings.append(Finding(path, line, 'hash-ignored-solidity', 'isValidSignature never reads its bytes32 hash parameter in the function body or modifier arguments'))
        static_call = whole('staticcall') + r'[ \t\r\n]*(?:\(|\{)'
        static = re.search(static_call, body)
        magic = re.search(r'(?<![0-9A-Za-z_])0x1626ba7e(?![0-9A-Za-z_])', body, re.I)
        selector = re.search(r'IERC1271[ \t\r\n]*\.[ \t\r\n]*isValidSignature[ \t\r\n]*\.[ \t\r\n]*selector', body)
        if static and (magic or selector) and not obviously_unrelated_staticcall(body, stripped):
            patterns = (r'\([ \t\r\n]*,[^;=()]*\)[ \t\r\n]*=[^;]*?' + static_call,
                        whole('pop') + r'[ \t\r\n]*\([ \t\r\n]*staticcall[ \t\r\n]*\(')
            offsets = set()
            for pattern in patterns:
                for form in re.finditer(pattern, body):
                    call = re.search(static_call, form.group())
                    if call is not None:
                        offsets.add(start + form.start() + call.start())
            for offset in sorted(offsets):
                if offset not in seen_success_offsets:
                    seen_success_offsets.add(offset)
                    findings.append(Finding(path, 1 + bisect_left(newlines, offset), 'success-ignored', 'staticcall success flag is dropped while the return value is compared with the ERC-1271 magic value'))
    return findings


def update_brackets(line: str, stack: List[str]) -> bool:
    """Track implicit joins in already stripped Vyper source."""
    pairs = {')': '(', ']': '[', '}': '{'}
    for char in line:
        if char in '([{':
            stack.append(char)
        elif char in ')]}':
            if not stack or stack[-1] != pairs[char]:
                return False
            stack.pop()
    return True


def check_vyper(path: str, stripped: str) -> List[Finding]:
    findings: List[Finding] = []
    for match in re.finditer(r'^([ \t]*)def[ \t]+isValidSignature[ \t]*\(', stripped, re.M):
        indent = len(match.group(1))
        # Walk the contiguous preceding decorator block at the same indentation.
        decorators = []  # type: List[str]
        for previous in reversed(stripped[:match.start()].splitlines()):
            if not previous.strip():
                continue
            previous_indent = len(previous) - len(previous.lstrip(' \t'))
            if previous_indent != indent or not previous.lstrip(' \t').startswith('@'):
                break
            decorators.append(previous.strip())
        if '@internal' in decorators:
            continue
        if indent:
            for previous in reversed(stripped[:match.start()].splitlines()):
                if not previous.strip():
                    continue
                previous_indent = len(previous) - len(previous.lstrip(' \t'))
                if previous_indent < indent:
                    break
            else:
                previous = ''
            if re.match(r'^[ \t]*interface[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*:', previous):
                continue
        end = closing(stripped, match.end() - 1, '(', ')')
        if end is None:
            continue
        param = re.fullmatch(r'[ \t\r\n]*([A-Za-z_][A-Za-z0-9_]*)[ \t\r\n]*:[ \t\r\n]*bytes32(?![A-Za-z0-9_])[ \t\r\n]*', stripped[match.end():end].split(',')[0])
        if not param:
            continue
        colon = stripped.find(':', end + 1)
        if colon < 0:
            continue
        lines = stripped[colon + 1:].split('\n')
        body_lines = [lines[0]]
        pending = []  # type: List[str]
        stack = []  # type: List[str]
        if update_brackets(lines[0], stack):
            for line in lines[1:]:
                if not stack and line.strip() and len(line) - len(line.lstrip(' \t')) <= indent:
                    break
                if stack:
                    pending.append(line)
                else:
                    body_lines.append(line)
                if not update_brackets(line, stack):
                    break
                if not stack and pending:
                    body_lines.extend(pending)
                    pending.clear()
        body = '\n'.join(body_lines)
        if not reads_identifier(body, param.group(1)):
            findings.append(Finding(path, 1 + stripped.count('\n', 0, match.start()), 'hash-ignored-vyper', 'isValidSignature never reads its bytes32 hash parameter (comments and docstrings do not count)'))
    return findings


def classify_file(path: str, text: str) -> List[Finding]:
    from .strip import strip_code
    lower = path.lower()
    if lower.endswith('.sol'):
        return check_solidity(path, strip_code(text, 'sol'))
    if lower.endswith('.vy'):
        return check_vyper(path, strip_code(text, 'vy'))
    return []
