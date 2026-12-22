"""Synthetic mount identity qualification; no real device or mount is changed."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import inventory_exchange as exchange
import inventory_extended
import inventory_external_health
import inventory_signatures
import inventory_toolchain

ENROLLED="aaaaaaaa-2222-4333-8444-555555555555"
OTHER="99999999-2222-4333-8444-555555555555"

class MountIdentity(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.mount=Path(t.name).resolve();self.receipts=self.mount/"Receipts"
        self.receipts.mkdir(mode=0o700)
        self.rows=[self.row()]
    def row(self,**changes):
        return {"target":str(self.mount),"fstype":"ext4","uuid":ENROLLED,**changes}
    def check(self,fstype="ext4",uuid=ENROLLED):
        done=subprocess.CompletedProcess([],0,json.dumps({"filesystems":self.rows}),"")
        with mock.patch.object(exchange.subprocess,"run",return_value=done) as run:
            try:return exchange.mounted(self.mount,self.receipts,fstype,uuid)
            finally:self.calls=run.call_count
    def test_enrolled_ext4_is_accepted(self):
        self.assertEqual(self.check(),self.receipts)
    def test_different_disk_at_same_path_is_refused(self):
        for value in (OTHER,None,ENROLLED.upper()):
            self.rows=[self.row(uuid=value)]
            with self.assertRaises(exchange.MountMismatch):self.check()
    def test_absent_drive_falling_through_to_root_is_refused(self):
        self.rows=[self.row(target="/")]
        with self.assertRaises(exchange.MountMismatch):self.check()
    def test_reformatted_drive_is_refused_with_a_reason(self):
        with self.assertRaises(exchange.MountMismatch) as caught:self.check("fuseblk",None)
        self.assertEqual(exchange.refusal(caught.exception),"mount_identity_mismatch")
        self.assertEqual(exchange.refusal(ValueError("/private/path")),"refused")
    def test_ambiguous_or_missing_rows_are_refused(self):
        for rows in ([],[self.row(),self.row()]):
            self.rows=rows
            with self.assertRaises(exchange.MountMismatch):self.check()
    def test_invalid_expectations_refuse_before_any_probe(self):
        for fstype,uuid in (("ext4",None),("ext4",""),("ext4","not-a-uuid"),("ext4",ENROLLED+"\n"),
                            ("fuse.sshfs",ENROLLED),("xfs",ENROLLED)):
            with self.assertRaises(ValueError):self.check(fstype,uuid)
            self.assertEqual(self.calls,0)
    def test_existing_remote_and_ntfs_callers_keep_working(self):
        for fstype in ("fuse.sshfs","fuseblk"):
            self.rows=[self.row(fstype=fstype,uuid=None)]
            self.assertEqual(self.check(fstype,None),self.receipts)
        self.rows=[self.row(fstype="fuseblk",uuid="0123456789ABCDEF")]
        self.assertEqual(self.check("fuseblk","0123456789ABCDEF"),self.receipts)
    def test_aggregate_reports_mismatch_distinctly(self):
        self.rows=[self.row(uuid=OTHER)]
        done=subprocess.CompletedProcess([],0,json.dumps({"filesystems":self.rows}),"")
        with mock.patch.object(exchange.subprocess,"run",return_value=done):
            hosts=exchange.aggregate(self.mount,self.receipts,self.receipts,"ext4",ENROLLED)["hosts"]
        self.assertEqual([(h["state"],h["reason"]) for h in hosts],[("invalid","mount_identity_mismatch")]*2)
    def test_incomplete_expectation_stops_every_reader(self):
        with self.assertRaises(ValueError):exchange.aggregate(self.mount,self.receipts,self.receipts,"ext4")
        for read in (inventory_signatures.verify,inventory_extended.aggregate):
            with self.assertRaisesRegex(ValueError,"enrolled filesystem UUID"):
                read(argparse.Namespace(fstype="ext4",mount_uuid=None))
    def test_coordinator_still_reads_a_mismatched_aggregate(self):
        self.rows=[self.row(uuid=OTHER)]
        done=subprocess.CompletedProcess([],0,json.dumps({"filesystems":self.rows}),"")
        with mock.patch.object(exchange.subprocess,"run",return_value=done):
            report=exchange.aggregate(self.mount,self.receipts,self.receipts,"ext4",ENROLLED)
        out=self.receipts/"fleet.json";exchange.replace(out,report)
        rows,_,_=inventory_toolchain.read_aggregate(out,exchange.now())
        self.assertEqual([r["state"] for r in rows],["invalid"]*2)

class CommandLines(unittest.TestCase):
    """Every entry point must carry the expectation through to the check."""
    def run_main(self,module,argv):
        seen=[]
        def record(mount,directory,fstype,uuid=None):
            seen.append((fstype,uuid));raise exchange.MountMismatch("synthetic")
        err=io.StringIO()
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve();(root/"in").touch(mode=0o600)
            argv=[str(root/x[1:]) if x.startswith("@") else x for x in argv]
            with mock.patch.object(module,"mounted",record),mock.patch.object(sys,"argv",["tool",*argv]), \
                 contextlib.redirect_stderr(err),contextlib.redirect_stdout(io.StringIO()):
                try:code=module.main()
                except SystemExit as e:code=e.code
        return code,seen,err.getvalue()
    def test_signing_publisher(self):
        code,seen,err=self.run_main(inventory_signatures,["publish","--mount","/m","--fstype","ext4","--mount-uuid",ENROLLED,
            "--source","@in","--key","@key","--receipts","/m/r","--slot","home-server"])
        self.assertEqual((code,seen),(1,[("ext4",ENROLLED)]))
        self.assertIn("mount_identity_mismatch",err)
    def test_heartbeat_and_extended_expose_the_same_arguments(self):
        for module,mode in ((inventory_external_health,"publish"),(inventory_extended,"aggregate"),(inventory_extended,"collect")):
            out=io.StringIO()
            with mock.patch.object(sys,"argv",["tool",mode,"--help"]),contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit):module.main()
            self.assertIn("--mount-uuid",out.getvalue());self.assertIn("ext4",out.getvalue())
    def test_default_keeps_previous_filesystem_expectation(self):
        p=argparse.ArgumentParser();exchange.add_mount_arguments(p,"fuseblk")
        self.assertEqual(vars(p.parse_args([])),{"fstype":"fuseblk","mount_uuid":None})
if __name__=="__main__":
    os.umask(0o077);unittest.main()
