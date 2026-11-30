from typing import List, Tuple
from .load import Snapshot
from .rules import Finding, classify_file


ORDER = {'too-large': 0, 'not-utf8': 1, 'hash-ignored-vyper': 2, 'hash-ignored-solidity': 3, 'success-ignored': 4}


def scan(snapshot: Snapshot) -> List[Finding]:
    findings = list(snapshot.notes)
    for path, text in snapshot.files:
        findings.extend(classify_file(path, text))
    return sorted(findings, key=lambda f: (f.path, f.line, ORDER[f.rule]))


def render(findings: List[Finding], scanned: int) -> Tuple[str, int]:
    if not findings:
        return 'no findings ({} files scanned)\n'.format(scanned), 0
    lines = ['{}:{}: {}: {}\n'.format(f.path.encode('unicode_escape').decode('ascii'), f.line, f.rule, f.detail) for f in findings]
    lines.append('findings: {} ({} files scanned)\n'.format(len(findings), scanned))
    return ''.join(lines), 1
