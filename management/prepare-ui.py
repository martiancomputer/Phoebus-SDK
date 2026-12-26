#!/usr/bin/env python3
"""Stage the same UI representations for the firmware and signed UI updates."""
import gzip
import sys
from pathlib import Path

source, output = map(Path, sys.argv[1:])
output.mkdir(parents=True, exist_ok=True)
for name in ('index.html', 'app.js', 'monitor.js', 'admin.js', 'style.css', 'login.css'):
    asset = source / name
    if asset.is_symlink() or not asset.is_file() or not 0 < asset.stat().st_size <= 300 * 1024:
        raise SystemExit('Invalid asset ' + name)
    raw = asset.read_bytes()
    packed = gzip.compress(raw, compresslevel=9, mtime=0)
    for filename, data in ((name, raw), (name + '.gz', packed)):
        target = output / filename
        if target.is_symlink():
            raise SystemExit('Invalid output ' + filename)
        target.write_bytes(data)
        target.chmod(0o644)
