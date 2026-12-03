import os
from typing import Callable, List, NamedTuple, Optional, Tuple
from .rules import Finding


class Snapshot(NamedTuple):
    files: List[Tuple[str, str]]
    notes: List[Finding]


def load_folder(root: str, is_symlink: Callable[[str], bool] = os.path.islink, read_bytes: Optional[Callable[[str], bytes]] = None) -> Snapshot:
    files: List[Tuple[str, str]] = []
    notes: List[Finding] = []
    skipped = {'node_modules', '.git', '__pycache__', '.venv', 'venv', 'dist', 'build', '.tox'}

    def visit(folder: str, relative: str) -> None:
        with os.scandir(folder) as entries:
            for entry in entries:
                path = os.path.join(folder, entry.name)
                display = relative + '/' + entry.name if relative else entry.name
                if is_symlink(path):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in skipped and not entry.name.startswith('.'):
                        visit(path, display)
                elif entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(('.sol', '.vy')):
                    if read_bytes is None:
                        with open(path, 'rb') as source:
                            data = source.read(1048577)
                    else:
                        data = read_bytes(path)
                    if len(data) > 1048576:
                        notes.append(Finding(display, 0, 'too-large', 'file is over 1 MiB; not scanned'))
                        continue
                    if data.startswith(b'\xef\xbb\xbf'):
                        data = data[3:]
                    try:
                        files.append((display, data.decode('utf-8')))
                    except UnicodeDecodeError:
                        notes.append(Finding(display, 0, 'not-utf8', 'file is not valid UTF-8; not scanned'))
    visit(root, '')
    return Snapshot(files, notes)
