import contextlib
import io
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml


class ServerCampaignTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        adapter = self.root / 'source'
        adapter.mkdir()
        (adapter / 'adapter.yaml').write_text(yaml.safe_dump({
            'command': ['docker', 'run', '--rm', '-i', '-e', 'AUTOSDLS_RESET', 'test-adapter'],
            'outputs': {'OK': [0]},
        }))
        (adapter / 'sibling.txt').write_text('descriptor dependency')
        jar = self.root / 'test.jar'
        jar.touch()
        plan = self.root / 'plan.yaml'
        plan.write_text(yaml.safe_dump({
            'out': str(self.root / 'out'), 'jar': str(jar), 'areas': {},
            'targets': {'test': {'adapter': str(adapter), 'image': 'selected-adapter',
                                 'env': {'AUTOSDLS_RESET': 'reinit', 'UNCHANGED': 'base'}}},
            'extras': {'attacks': False, 'questions': 'Q01',
                       'questions_env': {'AUTOSDLS_RESET': 'soft', 'NEW_VALUE': 7}},
        }))
        argv = ['server-campaign.py', '--plan', str(plan), '--phases', '', '--retry-failed']
        with patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
            self.ns = runpy.run_path(str(Path(__file__).with_name('server-campaign.py')))

    def docker_env(self, command):
        # Docker uses the last assignment for each name.
        env = {}
        for i, arg in enumerate(command[:-1]):
            if arg == '-e':
                name, sep, value = command[i + 1].partition('=')
                env[name] = value if sep else os.environ.get(name)
        return env

    def assert_run_env(self, call, expected):
        command = call.args[0]
        adapter = Path(command[command.index('--adapter') + 1])
        descriptor = yaml.safe_load((adapter / 'adapter.yaml').read_text())
        actual = self.docker_env(descriptor['command'])
        for name, value in expected.items():
            self.assertEqual(value, actual[name])
            self.assertEqual(value, call.kwargs['env'][name])
        self.assertEqual('selected-adapter', descriptor['command'][-1])
        self.assertTrue((adapter / 'sibling.txt').exists())
        return adapter

    def test_reset_control_overrides_reach_docker_without_changing_baseline(self):
        target = self.ns['targets']['test']
        learn = self.ns['learn']
        with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as run:
            learn(target, str(self.root / 'out' / 'baseline'), {}, '1g', 10)
            baseline = self.assert_run_env(run.call_args, {'AUTOSDLS_RESET': 'reinit', 'UNCHANGED': 'base'})
            learn(target, str(self.root / 'out' / 'alternative'), {}, '1g', 10,
                  env={'AUTOSDLS_RESET': 'soft'})
            alternative = self.assert_run_env(run.call_args, {'AUTOSDLS_RESET': 'soft', 'UNCHANGED': 'base'})
        self.assertNotEqual(baseline, alternative)
        self.assertEqual('reinit', self.docker_env(yaml.safe_load(
            (baseline / 'adapter.yaml').read_text())['command'])['AUTOSDLS_RESET'])
        self.assertEqual('reinit', target['env']['AUTOSDLS_RESET'])

    def test_questions_environment_reaches_docker(self):
        with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as run:
            self.ns['extras']()
            self.assert_run_env(run.call_args, {'AUTOSDLS_RESET': 'soft', 'NEW_VALUE': '7', 'UNCHANGED': 'base'})

    def test_questions_retry_preserves_previous_attempt(self):
        attempts = []

        def run_question(command, **kwargs):
            output = Path(command[command.index('--out') + 1])
            # Match question_scenarios.py: an existing output directory is an error.
            output.mkdir(parents=True, exist_ok=False)
            (output / 'evidence.txt').write_text(str(len(attempts)))
            attempts.append(output)
            return subprocess.CompletedProcess(command, 2 if len(attempts) == 1 else 0)

        with patch.object(subprocess, 'run', side_effect=run_question) as run:
            self.ns['extras']()
            self.ns['extras']()
            self.ns['extras']()  # successful completion must still be skipped
            self.assertEqual(2, run.call_count)
        self.assertNotEqual(attempts[0], attempts[1])
        self.assertEqual('0', (attempts[0] / 'evidence.txt').read_text())
        self.assertEqual('1', (attempts[1] / 'evidence.txt').read_text())

    def test_retry_failed_retries_exit_one_for_preflight_and_learning(self):
        directory = self.root / 'out' / 'preflight' / 'test'
        directory.mkdir(parents=True)
        (directory / 'adapter-check.rc').write_text('1\n')
        target = self.ns['targets']['test']
        self.assertFalse(self.ns['alive'](target))
        for name in ('adapter-check', 'learn', 'python-extras'):
            (directory / (name + '.rc')).write_text('1\n')
            rc = self.ns['step'](str(directory), name, [sys.executable, '-c', 'pass'], 10)
            self.assertEqual('0', rc)
        self.assertTrue(self.ns['alive'](target))

    def test_only_declared_verdict_exits_are_retained(self):
        directory = self.root / 'out'
        for code in ('1', '3'):
            (directory / 'verdict.rc').write_text(code + '\n')
            with patch.object(subprocess, 'run') as run:
                self.assertEqual(code, self.ns['step'](str(directory), 'verdict', ['unused'], 10,
                                                       verdict_codes=('1', '3')))
                run.assert_not_called()
            (directory / 'failure.rc').write_text(code + '\n')
            self.assertEqual('0', self.ns['step'](str(directory), 'failure',
                                                 [sys.executable, '-c', 'pass'], 10))


if __name__ == '__main__':
    unittest.main()
