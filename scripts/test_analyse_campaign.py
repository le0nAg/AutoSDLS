import contextlib
import io
from pathlib import Path
import runpy
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch


class AnalyseCampaignTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as root:
            with patch.object(sys, 'argv', ['analyse-campaign.py', root]), contextlib.redirect_stdout(io.StringIO()):
                cls.ns = runpy.run_path(str(Path(__file__).with_name('analyse-campaign.py')))

    def test_minimization_merges_equivalent_states_and_ignores_unreachable_states(self):
        trans = {0: {'a': ('OK', 1), 'b': ('OK', 2)},
                 1: {'a': ('OK', 1), 'b': ('OK', 1)},
                 2: {'a': ('OK', 2), 'b': ('OK', 2)},
                 3: {'a': ('ERROR', 3), 'b': ('ERROR', 3)}}
        self.assertEqual(1, self.ns['minimal_size'](0, trans, ['a', 'b']))
        self.assertEqual(1, self.ns['minimal_size'](0, trans, []))

    def test_long_distinguishing_chain_does_not_expand_nested_signatures(self):
        trans = {i: {'a': ('END' if i == 99 else 'OK', min(i + 1, 99)),
                     'b': ('OK', i)} for i in range(100)}

        def timed_out(*_):
            raise AssertionError('partition refinement exceeded five seconds')

        old = signal.signal(signal.SIGALRM, timed_out)
        signal.alarm(5)
        try:
            self.assertEqual(100, self.ns['minimal_size'](0, trans, ['a', 'b']))
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)


if __name__ == '__main__':
    unittest.main()
