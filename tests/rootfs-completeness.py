#!/usr/bin/env python3
"""Packaging regressions: incomplete services and image-namespace link checks."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('validator',Path(__file__).resolve().parents[1]/'rootfs/validate-rootfs.py')
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)

class Rootfs(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        for name in v.PROGRAMS:
            p=self.root/'bin'/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('#!/bin/sh\n');p.chmod(0o755)
        for name in ('init','lib/firmware/regulatory.db','lib/firmware/regulatory.db.p7s','etc/s6/source/ok-all/type'):
            p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('bundle\n' if name.endswith('/type') else 'fixture')
    def tearDown(self):self.tmp.cleanup()
    def test_complete(self):self.assertEqual(v.validate(self.root),[])
    def test_empty_retired_service(self):
        (self.root/'etc/s6/source/leds').mkdir()
        self.assertTrue(any('leds: missing type' in x for x in v.validate(self.root)))
    def test_missing_management(self):
        (self.root/'bin/mgmtd').unlink()
        self.assertTrue(any('mgmtd' in x for x in v.validate(self.root)))
    def test_absolute_image_link(self):
        p=self.root/'bin/mgmtd';p.unlink();p.symlink_to('/bin/busybox')
        self.assertEqual(v.validate(self.root),[])
    def test_broken_link(self):
        p=self.root/'bin/mgmtd';p.unlink();p.symlink_to('/not-in-image')
        self.assertTrue(any('mgmtd' in x for x in v.validate(self.root)))
    def test_symlink_escape_and_loop(self):
        p=self.root/'bin/mgmtd';p.unlink();p.symlink_to('../../host-file')
        self.assertTrue(any('mgmtd' in x for x in v.validate(self.root)))
        p.unlink();p.symlink_to('mgmtd')
        self.assertTrue(any('mgmtd' in x for x in v.validate(self.root)))
    def test_missing_firmware(self):
        (self.root/'lib/firmware/regulatory.db').unlink()
        self.assertTrue(any('regulatory.db' in x for x in v.validate(self.root)))
    def test_host_elf_rejected(self):
        p=self.root/'bin/mgmtd';p.write_bytes(b'\x7fELF\x02\x01'+b'\0'*12+b'\x3e\0')
        self.assertTrue(any('MIPS' in x for x in v.validate(self.root)))
    def test_missing_bundle_reference(self):
        (self.root/'etc/s6/source/ok-all/contents').write_text('missing-daemon\n')
        self.assertTrue(any('unknown contents entry' in x for x in v.validate(self.root)))

if __name__=='__main__':unittest.main()
