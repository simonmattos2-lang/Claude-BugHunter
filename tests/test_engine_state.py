import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "engine"))
import engine as E  # noqa: E402
import memory as M  # noqa: E402


class Resume(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, BUGHUNTER_MEMORY_DIR=os.path.join(tmp.name, "mem"))
        env.start()
        self.addCleanup(env.stop)
        out = contextlib.redirect_stdout(io.StringIO())
        out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)
        path = os.path.join(tmp.name, "s.json")
        with open(path, "w") as fh:
            json.dump({"name": "e", "in_scope": ["a.com"], "seeds": []}, fh)
        self.e = E.Engine(path, tmp.name, "m", 5, 5, 5, parallel=1)

    @staticmethod
    def item(param):
        return {"url": "http://a.com/x", "vuln_class": "idor", "param": param}

    def negatives(self):
        return M._read(os.path.join(M._root(), "negatives.jsonl"))

    def test_second_param_is_still_validated(self):
        self.e.eng.state.update(candidates=[self.item("id"), self.item("uid")], confirmed=[self.item("id")])
        with mock.patch.object(self.e, "_validate_agent", return_value={"real": True}) as v:
            self.e.validate()
        self.assertEqual([c.args[0]["param"] for c in v.call_args_list], ["uid"])

    def test_verifier_error_is_not_a_negative(self):
        self.e.eng.mark_tested(self.item("id"))
        self.e.eng.add_candidate(self.item("id"))
        with mock.patch.object(E.A, "run_agent", return_value={"error": "timeout"}):
            self.e.validate()
        self.e.report()
        self.assertEqual(self.negatives(), [])
        with mock.patch.object(self.e, "_validate_agent", return_value={"real": False}):
            self.e.validate()
        self.e.report()
        self.e.report()
        self.assertEqual(len(self.negatives()), 1)

    def test_candidate_now_out_of_scope_is_not_validated(self):
        self.e.eng.add_candidate({**self.item("id"), "url": "http://b.com/x"})
        with mock.patch.object(self.e, "_validate_agent") as v:
            self.e.validate()
        v.assert_not_called()

    def test_skipped_items_are_not_negatives(self):
        self.e.eng.mark_tested(self.item("id"), skipped=True)
        self.e.report()
        self.assertEqual(self.negatives(), [])

    def test_already_inflated_ledger_is_not_trusted(self):
        os.makedirs(M._root())
        for _ in range(9):
            M._append(os.path.join(M._root(), "negatives.jsonl"),
                      {"host": "a.com", "stack_sig": "php", "vuln_class": "xss"})
        self.assertFalse(M.skip_decision("b.com", ["php"], {"url": "http://b.com", "vuln_class": "xss"})["skip"])


if __name__ == "__main__":
    unittest.main()
