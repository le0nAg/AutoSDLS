import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


class AttackerCapabilitiesTest(unittest.TestCase):
    def test_all_symbols_have_roles_under_both_carrier_policies(self):
        root = Path(__file__).resolve().parent.parent
        alphabet = yaml.safe_load((root / 'catalogue/alphabet-d45.yaml').read_text())['inputs']
        with tempfile.TemporaryDirectory() as tmp:
            for carrier in ('auth', 'clear'):
                manifest = Path(tmp) / (carrier + '.json')
                result = subprocess.run([sys.executable, 'scripts/check-attacks.py', '--carrier', carrier,
                                         '--json', str(manifest)], cwd=root, capture_output=True, text=True)
                self.assertEqual(0, result.returncode, result.stdout + result.stderr)
                roles = json.loads(manifest.read_text())['roles']
                self.assertEqual(set(alphabet), set(roles))
                for symbol in ('CREATE_SA_TRUNC(SPI_1)', 'OTAR_ZEROLEN(KEY_A)'):
                    self.assertEqual('reject', roles[symbol]['expect'])
                    self.assertEqual('atk' if carrier == 'clear' else 'n/a', roles[symbol]['A_link'])
                    self.assertEqual('atk', roles[symbol]['A_op'])
                for symbol in ('CREATE_SA_WITH_ARSN(SPI_1)', 'REKEY_SA_SPLIT(SPI_1, KEY_A, KEY_B)',
                               'SET_ARSN(SPI_1, ARSN_ONE)'):
                    self.assertEqual('state', roles[symbol]['expect'])
                    self.assertEqual('atk' if carrier == 'clear' else 'n/a', roles[symbol]['A_link'])
                    self.assertEqual('atk', roles[symbol]['A_op'])


if __name__ == '__main__':
    unittest.main()
