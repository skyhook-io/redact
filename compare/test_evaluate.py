import hashlib
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import evaluate

spec = importlib.util.spec_from_file_location("charts", Path(__file__).parents[1] / "docs/img/charts.py")
charts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(charts)


class Evaluation(unittest.TestCase):
    def test_offsetting_changes(self):
        _, diff = evaluate.report({"coverage": [True, False]}, {"coverage": [False, True]}, "a1")
        self.assertEqual(diff, {"coverage": {"added": [1], "removed": [2]}})
        with self.assertRaises(ValueError):
            evaluate.report({"coverage": [True]}, {"coverage": []}, "a1")

    def test_verified_cache(self):
        with TemporaryDirectory() as tmp, patch.object(evaluate, "CACHE", Path(tmp)):
            sha = hashlib.sha256(b"ok").hexdigest()
            path = Path(tmp) / sha
            path.write_bytes(b"ok")
            self.assertEqual(evaluate.cached(sha, "unused"), path)
            path.write_bytes(b"wrong")
            with self.assertRaises(ValueError):
                evaluate.cached(sha, "unused")

    def test_profiles_and_exclusions(self):
        # The deep profile wins on external data only. Counting our suite,
        # the tool's own suite or its default profile changes this result.
        tools = charts.TOOLS + list(charts.PROFILES.values())
        logs = {t: dict(lines=32000, changed=1, errors=0) for t in tools}
        sets = []
        for name in ("ours", "goredact", "betterleaks", "pii-shield", "portcullis", "mask-go", "flare-redact"):
            rows = [dict(tool=t, secrets=1, hidden=int(t == "goredact-deep" and name not in ("ours", "goredact")),
                         errors=0, notGraded=0, plainCases=1, changedPlain=0) for t in tools]
            sets.append(dict(name=name, textRows=rows, imported=1, skipped=False))
        speed = [dict(tool=t, errors=0, chunkMBPerSec=2 if t == "goredact" else 1) for t in tools]
        data = dict(sets=sets, speed=speed)
        self.assertEqual(charts.measurements(data, logs)[0], ("goredact", 5, 5, 1, 0, 5, 2))
        logs["goredact-deep"]["lines"] -= 1
        with self.assertRaises(ValueError):
            charts.measurements(data, logs)
