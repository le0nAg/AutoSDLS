import unittest
from pathlib import Path
import sys
import tempfile

from question_scenarios import Step, assess, material_matches, rotation_steps, run_case


class QuestionVerdictTest(unittest.TestCase):
    def test_failed_setup_and_missing_capture_are_inconclusive(self):
        step = Step('CAPTURE_FRAME')
        self.assertEqual('INCONCLUSIVE', assess(step, 'NO_FRAME'))
        self.assertEqual('INCONCLUSIVE', assess(step, 'ERROR'))

    def test_old_frame_acceptance_and_known_rejection(self):
        step = rotation_steps(False)[-1]
        self.assertEqual('VIOLATED', assess(step, 'OK'))
        self.assertIsNone(assess(step, 'AUTH_FAILED'))
        self.assertIsNone(assess(step, 'ANTIREPLAY_FAIL'))
        self.assertEqual('INCONCLUSIVE', assess(step, 'NO_RESPONSE'))
        self.assertEqual('INCONCLUSIVE', assess(step, 'REFUSED'))
        self.assertEqual('INCONCLUSIVE', assess(step, 'ERROR'))

    def test_rotation_requires_fresh_traffic_before_old_frame_probe(self):
        steps = rotation_steps(False)
        self.assertEqual(['APPLY_VALID', 'PROC_VALID', 'PROC_CAPTURED'],
                         [s.symbol for s in steps[-3:]])
        self.assertEqual('INCONCLUSIVE', assess(steps[-2], 'KEY_INVALID_STATE'))

    def test_accepted_and_withheld_variants_differ_by_one_delivery(self):
        withheld = [s.symbol for s in rotation_steps(False)]
        accepted = [s.symbol for s in rotation_steps(True)]
        accepted.pop(accepted.index('CAPTURE_FRAME') + 1)
        self.assertEqual(withheld, accepted)

    def test_recovery_failure_is_a_bounded_availability_failure(self):
        step = Step('PROC_CAPTURED', failure='VIOLATED')
        self.assertEqual('VIOLATED', assess(step, 'ANTIREPLAY_FAIL'))
        self.assertEqual('INCONCLUSIVE', assess(step, 'NO_FRAME'))
        self.assertEqual('INCONCLUSIVE', assess(step, 'REFUSED'))

    def test_success_without_new_material_cannot_establish_rotation(self):
        step = next(s for s in rotation_steps(False) if s.symbol == 'OTAR_ALT(KEY_A)')
        self.assertFalse(material_matches(step, 'FSR key_a_material=1'))
        self.assertFalse(material_matches(step, 'UNSUPPORTED'))
        self.assertTrue(material_matches(step, 'FSR key_a_material=2'))

    def test_runner_stops_on_failed_prerequisite_and_keeps_raw_evidence(self):
        program = '''
import sys
for line in sys.stdin:
    line = line.strip()
    print({'HELLO': 'AUTOSDLS 1 fake', 'CAPS': 'CAPS OTAR_ALT(KEY_A) PROC_CAPTURED',
           'RESET': 'OK', 'OBSERVE': 'FSR key_a_material=1',
           'STEP OTAR_ALT(KEY_A)': 'STATUS 0', 'STEP PROC_CAPTURED': 'STATUS 0',
           'QUIT': 'BYE'}[line], flush=True)
    if line == 'QUIT': break
'''
        adapter = {'command': [sys.executable, '-u', '-c', program], 'outputs': {'OK': [0]}, 'default': 'ERROR'}
        with tempfile.TemporaryDirectory() as directory:
            result, trace = run_case('Q03', [Step('OTAR_ALT(KEY_A)', material='2'),
                                           Step('PROC_CAPTURED', ('AUTH_FAILED',), forbidden=('OK',))],
                                     adapter, Path(directory), 2, 1)
            self.assertEqual('INCONCLUSIVE', result['verdict'])
            self.assertEqual(1, len(trace))
            self.assertEqual('STATUS 0', result['steps'][0]['response'])
            self.assertFalse(any(p['request'] == 'STEP PROC_CAPTURED' for p in result['protocol']))

    def test_runner_marks_missing_capability_without_executing_steps(self):
        program = '''
import sys
for line in sys.stdin:
    print('AUTOSDLS 1 fake' if line.strip() == 'HELLO' else 'CAPS PING', flush=True)
'''
        adapter = {'command': [sys.executable, '-u', '-c', program], 'outputs': {'OK': [0]}}
        with tempfile.TemporaryDirectory() as directory:
            result, trace = run_case('Q03', [Step('PROC_CAPTURED')], adapter, Path(directory), 2, 1)
            self.assertEqual('NOT_SUPPORTED', result['verdict'])
            self.assertEqual(['PROC_CAPTURED'], result['missing'])
            self.assertEqual([], trace)

    def test_partial_protocol_line_cannot_bypass_timeout(self):
        program = "import sys,time; sys.stdout.write('AUTOSDLS'); sys.stdout.flush(); time.sleep(5)"
        adapter = {'command': [sys.executable, '-u', '-c', program], 'outputs': {'OK': [0]}}
        with tempfile.TemporaryDirectory() as directory:
            result, trace = run_case('partial', [Step('PING')], adapter, Path(directory), 0.1, 1)
            self.assertEqual('INCONCLUSIVE', result['verdict'])
            self.assertIn('no complete response', result['error'])
            self.assertEqual([], trace)


if __name__ == '__main__':
    unittest.main()
