#!/usr/bin/env python3
"""Host-only service parser checks; never starts a service or writes /run."""
import pathlib
import subprocess
import tempfile

here = pathlib.Path(__file__).resolve().parent.parent
with tempfile.TemporaryDirectory() as temp:
    root = pathlib.Path(temp)
    binary = root / 'check'
    subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I'+str(here), str(here/'services.c'), str(here/'tests/services.c'), '-o', str(binary)], check=True)
    (root/'services').mkdir()
    def check(text, valid=True):
        (root/'services/demo.service').write_text(text)
        result = subprocess.run([str(binary), str(root)], capture_output=True)
        assert (result.returncode == 0) == valid, result.stderr
    good = 'name=demo\nexec=/run/rpk/bin/demo\nargv=literal ; $(value)\nrun_as=root\nenabled=true\nrestart=on-failure\n'
    check(good)
    check(good+'restart=never\n', False)
    check(good+'after=missing\n', False)
    check(good+'after=demo\n', False)
    check(good+'install=sh hook\n', False)
    check(good.replace('/run/rpk/bin/demo','/bin/sh'), False)
    check(good.replace('/run/rpk/bin/demo','/run/rpk/bin/..'), False)
    check(good.replace('/run/rpk/bin/demo','/run/rpk/bin/../../bin/sh'), False)
    check(good.replace('run_as=root','run_as=unknown-rpk-user'), False)
    check(good.replace('restart=on-failure','restart=always'), False)
    check(good.rstrip(), False)
    manifest = root/'services/demo.service'
    manifest.unlink()
    target=root/'outside';target.write_text(good);manifest.symlink_to(target)
    assert subprocess.run([str(binary),str(root)],capture_output=True).returncode != 0
print('restricted service manifest checks passed')
