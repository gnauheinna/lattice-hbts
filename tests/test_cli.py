"""Exercise the actual documented command-line workflow and report semantics."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from lhbts.__main__ import main


class CommandLineTests(unittest.TestCase):
    def invoke(self, arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            main(arguments)
        return json.loads(output.getvalue())

    def test_demo_both_variants_with_nonconsecutive_signers(self):
        result = self.invoke(["demo", "--seed", "00112233", "--signers", "1,3,5"])
        self.assertEqual([r["variant"] for r in result["runs"]], ["base", "optimized"])
        for run in result["runs"]:
            self.assertTrue(run["all_signatures_verified"])
            self.assertEqual(run["selected_signers"], [1, 3, 5])
            sizes = run["sizes"]
            self.assertEqual(sizes["total_outgoing_bytes"], 3*sizes["outgoing_bytes_per_party"])
        base, optimized = (r["sizes"] for r in result["runs"])
        self.assertLess(optimized["signature_bytes"], base["signature_bytes"])
        self.assertLess(optimized["outgoing_bytes_per_party"], base["outgoing_bytes_per_party"])

    def test_parameters_export_custom_benchmark_and_report(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "params.json"
            report = Path(folder) / "report.json"
            self.invoke(["parameters", "--output", str(config)])
            result = self.invoke(["benchmark", "--parameters", str(config), "--iterations", "2",
                                  "--variant", "optimized", "--seed", "ff", "--output", str(report)])
            self.assertEqual(result, json.loads(report.read_text()))
            self.assertEqual(result["runs"][0]["iterations"], 2)

    def test_invalid_requests_return_nonzero_exit(self):
        for extra in (["--signers", "1,1,2"], ["--signers", "1,2"],
                      ["--iterations", "0"], ["--seed", ""], ["--seed", "zz"]):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    main(["demo"] + extra)
                self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
