import datetime as dt
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace as NS
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_updates import classify,scan_cache,index_snapshot
class Cache(dict):
    def __iter__(self):return iter(self.values())
def cmp(a,b):return (a>b)-(a<b)
def package(name,i,c):
    return NS(fullname=name,is_installed=True,installed=NS(version=i),candidate=NS(version=c) if c else None)
class Updates(unittest.TestCase):
    def test_candidate_states_and_allowlist(self):
        c=Cache({"docker.io":package("docker.io","1","2"),"podman":package("podman","3","3"),
            "private-fixture":package("private-fixture","2","1"),"other":package("other","1",None)})
        r=scan_cache(c,cmp)
        self.assertEqual(r["candidate_states"],{"equal":1,"newer_candidate":1,"older_candidate":1,"no_candidate":1})
        self.assertEqual(set(r["selected_container_packages"]),{"docker.io","podman"})
        self.assertNotIn("private-fixture",str(r))
        self.assertEqual(r["candidate_manifest_sha256"],scan_cache(c,cmp)["candidate_manifest_sha256"])
    def test_index_snapshot(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);at=dt.datetime.now(dt.timezone.utc)
            (p/"fixture_InRelease").write_text("test")
            (p/"fixture_Packages.lz4").write_text("test")
            meta,rows=index_snapshot(p,at)
            self.assertEqual((meta["release_index_files"],meta["package_index_files"]),(1,1))
            self.assertNotIn("fixture",str(meta))
            (p/"unsafe_Packages").symlink_to(p/"fixture_InRelease")
            with self.assertRaises(ValueError):index_snapshot(p,at)
    def test_invalid_version(self):
        with self.assertRaises(ValueError):classify("1","bad\nvalue",cmp)
if __name__=="__main__":unittest.main()
