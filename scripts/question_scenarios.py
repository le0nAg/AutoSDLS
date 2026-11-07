#!/usr/bin/env python3
"""Run bounded recipient-side questions, keeping failed premises distinct from verdicts."""
import argparse
from dataclasses import dataclass
import datetime
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import time

import yaml

REPO = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Step:
    symbol: str
    expected: tuple = ('OK',)
    failure: str = 'INCONCLUSIVE'
    forbidden: tuple = ()
    material: str | None = None


def assess(step, output):
    if output in ('NO_FRAME', 'NO_RESPONSE', 'REFUSED', 'ERROR'):
        return 'INCONCLUSIVE'
    if output in step.expected:
        return None
    if output in step.forbidden:
        return 'VIOLATED'
    return step.failure


def material_matches(step, observation):
    if step.material is None:
        return True
    fields = dict(field.split('=', 1) for field in observation.split()[1:] if '=' in field)
    return fields.get('key_a_material') == step.material


def rotation_steps(accepted):
    # PING is explicit legitimate traffic: CryptoLib key updates depend on prior reply framing.
    # It is part of this scenario, never a silent repair of the target's state.
    steps = [Step(s) for s in [
        'PING', 'DEACTIVATE_KEY(KEY_A)', 'OTAR(KEY_A)', 'PING', 'ACTIVATE_KEY(KEY_A)',
        'REKEY_SA(SPI_1, KEY_A)', 'START_SA(SPI_1)', 'PROC_VALID', 'APPLY_VALID', 'CAPTURE_FRAME']]
    if accepted:
        steps.append(Step('PROC_CAPTURED'))
    steps.extend(Step(s) for s in [
        'STOP_SA(SPI_1)', 'EXPIRE_SA(SPI_1)', 'PING', 'DEACTIVATE_KEY(KEY_A)',
        'OTAR_ALT(KEY_A)', 'PING', 'ACTIVATE_KEY(KEY_A)', 'SET_ARSN(SPI_1)',
        'REKEY_SA(SPI_1, KEY_A)', 'START_SA(SPI_1)', 'APPLY_VALID', 'PROC_VALID'])
    steps.append(Step('PROC_CAPTURED', ('AUTH_FAILED', 'ANTIREPLAY_FAIL'), forbidden=('OK',)))
    # ApplySecurity uses the target's key store. Verify the uploaded material explicitly so
    # a successful round trip with an unchanged key cannot masquerade as new-key traffic.
    return [Step(s.symbol, s.expected, s.failure, s.forbidden,
                 '1' if s.symbol == 'OTAR(KEY_A)' else '2' if s.symbol == 'OTAR_ALT(KEY_A)' else None)
            for s in steps]


def scenarios(burst):
    operational = [Step('REKEY_SA(SPI_1, KEY_A)'), Step('START_SA(SPI_1)')]
    saved = operational + [Step('APPLY_VALID'), Step('PROC_SAVED')]
    reject_replay = Step('PROC_SAVED', ('ANTIREPLAY_FAIL',), forbidden=('OK',))
    capture = operational + [Step('APPLY_VALID'), Step('CAPTURE_FRAME')]
    forged = Step('PROC_BAD_MAC', ('AUTH_FAILED',), forbidden=('OK',))
    return {
        'Q01': saved + [reject_replay, Step('PROC_VALID')],
        'Q02': saved + [Step('STOP_SA(SPI_1)'), Step('START_SA(SPI_1)'),
                       reject_replay, Step('PROC_VALID')],
        'Q03a': rotation_steps(True),
        'Q03b': rotation_steps(False),
        'Q04-control': capture + [Step('PROC_CAPTURED')],
        'Q04': capture + [Step('PING'), Step('DEACTIVATE_KEY(KEY_A)'),
                         Step('PROC_CAPTURED', ('KEY_INVALID_STATE', 'SA_INVALID_STATE', 'BAD_KEY', 'BAD_SPI'),
                              forbidden=('OK',))],
        'Q05-control': capture + [Step('PROC_CAPTURED'), Step('PROC_VALID')],
        'Q05': capture + [forged, Step('PROC_CAPTURED', failure='VIOLATED'), Step('PROC_VALID')],
        'Q06-control': operational + [Step('PROC_VALID')],
        'Q06': [Step('REKEY_SA(SPI_1, KEY_A)'),
                Step('START_SA_BADMAC(SPI_1)', ('AUTH_FAILED',), forbidden=('OK',)),
                Step('PROC_VALID', ('SA_INVALID_STATE', 'BAD_SPI'), forbidden=('OK',)),
                Step('START_SA(SPI_1)'), Step('PROC_VALID')],
        'Q08': saved + [Step('CAPTURE_FRAME'), Step('STOP_SA(SPI_1)'), Step('EXPIRE_SA(SPI_1)'),
                        Step('DELETE_SA(SPI_1)'), Step('CREATE_SA(SPI_1)'),
                        Step('REKEY_SA(SPI_1, KEY_A)'), Step('START_SA(SPI_1)'),
                        Step('APPLY_VALID'), Step('PROC_VALID'),
                        Step('PROC_CAPTURED', ('ANTIREPLAY_FAIL', 'AUTH_FAILED'), forbidden=('OK',))],
        'Q10-control': capture + [Step('PROC_CAPTURED'), Step('PING'), Step('PROC_VALID')],
        'Q10': capture + [forged] * burst + [Step('PROC_CAPTURED', failure='VIOLATED'),
                 Step('PING', failure='VIOLATED'), Step('PROC_VALID', failure='VIOLATED')],
    }


def run_case(name, steps, adapter, out, timeout, query):
    record = {'question': name, 'verdict': 'INCONCLUSIVE', 'steps': [], 'protocol': []}
    trace = []
    process = None
    mapping = {code: label for label, codes in adapter['outputs'].items() for code in codes}
    work = out / name
    work.mkdir()
    command = [str((REPO / arg).resolve()) if not Path(arg).is_absolute() and (REPO / arg).is_file()
               else arg for arg in adapter['command']]
    with (out / (name + '.stderr')).open('w') as errors:
        try:
            process = subprocess.Popen(command, cwd=work, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=errors, text=True, bufsize=1)
            pending = bytearray()

            def request(command):
                process.stdin.write(command + '\n')
                process.stdin.flush()
                deadline = time.monotonic() + timeout
                while b'\n' not in pending:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                        raise TimeoutError('no complete response to ' + command)
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        raise RuntimeError('adapter exited during ' + command)
                    pending.extend(chunk)
                    if len(pending) > 1024 * 1024:
                        raise RuntimeError('adapter response exceeds one MiB')
                end = pending.index(b'\n')
                reply = bytes(pending[:end]).decode('ascii').strip()
                del pending[:end + 1]
                record['protocol'].append({'request': command, 'response': reply})
                if not reply:
                    raise RuntimeError('adapter exited during ' + command)
                return reply

            if not request('HELLO').startswith('AUTOSDLS 1 '):
                raise RuntimeError('invalid adapter handshake')
            caps_reply = request('CAPS')
            if not caps_reply.startswith('CAPS '):
                raise RuntimeError('invalid CAPS response')
            caps = set(caps_reply.split()[1:])
            missing = sorted({s.symbol for s in steps if s.symbol.replace(' ', '') not in caps})
            if missing:
                record.update(verdict='NOT_SUPPORTED', missing=missing)
                return record, trace
            if request('RESET') != 'OK':
                raise RuntimeError('RESET failed')
            record['initial_observation'] = request('OBSERVE')
            for step in steps:
                wire = 'STEP ' + step.symbol.replace(' ', '')
                response = request(wire)
                if response.startswith('REFUSED'):
                    output = 'REFUSED'
                elif response.startswith('STATUS '):
                    output = mapping.get(int(response.split()[1]), adapter.get('default', 'ERROR'))
                else:
                    raise RuntimeError('invalid STEP response: ' + response)
                observation = request('OBSERVE')
                record['steps'].append({'input': step.symbol, 'response': response, 'output': output,
                                        'expected': step.expected, 'observation': observation})
                trace.append(f'#{query} {step.symbol} -> {wire} => {response} -> {output}')
                verdict = assess(step, output)
                if verdict:
                    record.update(verdict=verdict, stopped_at=step.symbol)
                    return record, trace
                if not material_matches(step, observation):
                    record.update(verdict='INCONCLUSIVE', stopped_at=step.symbol,
                                  error='key_a_material readout missing or does not match the uploaded material')
                    return record, trace
            record['verdict'] = 'EXPECTED_ON_TRACE'
            if request('QUIT') != 'BYE' or process.wait(timeout=timeout) != 0:
                raise RuntimeError('adapter shutdown failed')
        except (OSError, ValueError, RuntimeError, TimeoutError, subprocess.TimeoutExpired) as error:
            record.update(verdict='INCONCLUSIVE', error=str(error))
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.wait()
                process.stdin.close()
                process.stdout.close()
    return record, trace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--adapter', type=Path, required=True, help='directory containing adapter.yaml')
    parser.add_argument('--out', type=Path, required=True, help='new directory outside the AutoSDLS repo')
    parser.add_argument('--questions', default='Q01,Q02,Q03,Q04,Q05,Q06,Q10')
    parser.add_argument('--burst', type=int, default=16)
    parser.add_argument('--timeout', type=float, default=15)
    args = parser.parse_args()
    if args.burst < 1 or args.timeout <= 0:
        parser.error('--burst and --timeout must be positive')
    out = args.out.resolve()
    if out.is_relative_to(REPO):
        parser.error('campaign evidence must be outside the AutoSDLS repository')
    requested = set(args.questions.split(','))
    cases = scenarios(args.burst)
    known = {name.split('-')[0].removesuffix('a').removesuffix('b') for name in cases}
    if requested - known:
        parser.error('unimplemented questions: ' + ', '.join(sorted(requested - known)))
    selected = {name: steps for name, steps in cases.items()
                if name.split('-')[0].removesuffix('a').removesuffix('b') in requested}
    adapter_path = args.adapter.resolve() / 'adapter.yaml'
    adapter = yaml.safe_load(adapter_path.read_text())
    out.mkdir(parents=True, exist_ok=False)
    shutil.copy2(adapter_path, out / 'adapter.yaml')
    shutil.copy2(__file__, out / 'question_scenarios.py')
    provenance = {'date': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  'adapter': str(adapter_path), 'command': adapter['command'],
                  'burst': args.burst, 'timeout': args.timeout, 'questions': sorted(requested),
                  'environment': {k: v for k, v in os.environ.items() if k.startswith('AUTOSDLS_')},
                  'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=REPO, text=True).strip(),
                  'limits': 'Finite traces only; response/readout evidence, no independent PoC or absence proof.'}
    (out / 'working-tree.patch').write_bytes(subprocess.check_output(['git', 'diff', 'HEAD'], cwd=REPO))
    (out / 'working-tree-status.txt').write_bytes(subprocess.check_output(['git', 'status', '--short'], cwd=REPO))
    provenance['source_hashes'] = {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest()
                                 for p in [Path(__file__), *sorted((REPO / 'adapters/cryptolib/harness').glob('*.[ch]'))]}
    (out / 'provenance.json').write_text(json.dumps(provenance, indent=2) + '\n')
    results, trace = [], []
    for query, (name, steps) in enumerate(selected.items(), 1):
        control = next((r for r in results if r['question'] == name + '-control'), None)
        if control is not None and control['verdict'] != 'EXPECTED_ON_TRACE':
            result, lines = {'question': name, 'verdict': 'INCONCLUSIVE', 'steps': [], 'protocol': [],
                             'error': 'paired control did not complete successfully'}, []
        else:
            result, lines = run_case(name, steps, adapter, out, args.timeout, query)
        results.append(result)
        trace.extend(lines)
        (out / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
        (out / 'questions_trace.log').write_text('\n'.join(trace) + '\n')
        print(name + ': ' + result['verdict'], flush=True)
    return 1 if any(r['verdict'] == 'VIOLATED' for r in results) else (
        2 if any(r['verdict'] != 'EXPECTED_ON_TRACE' for r in results) else 0)


if __name__ == '__main__':
    raise SystemExit(main())
