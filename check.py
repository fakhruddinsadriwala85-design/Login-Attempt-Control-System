"""check.py: checks your code the way a reviewer would.

    python check.py

Each line says PASS or FAIL, and a FAIL line says what came back instead. It loads your files fresh every
time, so run it after each TODO. Checks that write files work in a temporary copy of the practice data,
so your own files stay as they are. You do not need to change this file.
"""
from __future__ import annotations

import builtins
import contextlib
import getpass
import importlib
import io
import os
import re
import shutil
import sys
import tempfile
import threading
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True          # no __pycache__ folders from the checks
OUT = sys.stdout                         # the terminal: your code's own prints are hidden during a check
LIMIT = 30                               # seconds one check may take
CHECKS: list[tuple[str, object]] = []
results: list[bool] = []


def no_typing(*args, **kwargs):
    raise EOFError('check.py cannot type into input() or getpass(): call them only inside main()')


builtins.input = no_typing
getpass.getpass = no_typing


class Skip(Exception):
    pass


class TooSlow(Exception):
    """A check ran past LIMIT (not Python's TimeoutError, which your own code may raise)."""


def check(name: str):
    """Register a check. Checks run in the order they are written."""
    def register(fn):
        CHECKS.append((name, fn))
        return fn
    return register


def expect(condition, message: str):
    if not condition:
        raise AssertionError(message)


def needs(value, what: str):
    if value is None:
        raise Skip(f'skipped: {what} did not work, so this cannot be tested yet')
    return value


def load(name: str):
    """Import one of your files fresh, so every check sees your latest code."""
    for loaded in [m for m in sys.modules if m == name or m.startswith(name + '.')]:
        del sys.modules[loaded]
    importlib.invalidate_caches()
    return importlib.import_module(name)


def workdir() -> Path:
    """A fresh temporary folder with a copy of data/, for checks that write files."""
    folder = Path(tempfile.mkdtemp(prefix='check-'))
    if (HERE / 'data').is_dir():
        shutil.copytree(HERE / 'data', folder / 'data')
    return folder


def short(value, size: int = 70) -> str:
    text = repr(value)
    return text if len(text) <= size else text[:size - 3] + '...'


def not_installed(err: BaseException) -> bool:
    """True when err is a missing package that requirements.txt lists (so pip install is the fix)."""
    path = HERE / 'requirements.txt'
    if not isinstance(err, ModuleNotFoundError) or not err.name or not path.exists():
        return False
    listed = {re.split(r'[<>=!~;\[\s]', line.strip(), maxsplit=1)[0].lower().replace('-', '_')
              for line in path.read_text(encoding='utf-8').splitlines() if line.strip() and line[0] != '#'}
    return err.name.split('.')[0].lower() in listed


def explain(err: BaseException) -> str:
    if isinstance(err, NotImplementedError):
        return f'not written yet: {err}' if str(err) else 'not written yet'
    if isinstance(err, (AssertionError, Skip, TooSlow)):
        return str(err)
    if not_installed(err):
        return f'{err}: turn on .venv, then run pip install -r requirements.txt'
    if isinstance(err, SyntaxError) and err.filename:
        return f'SyntaxError: {err.msg} ({Path(err.filename).name}, line {err.lineno})'
    frames = [f for f in traceback.extract_tb(err.__traceback__)
              if Path(f.filename).resolve().parent == HERE and Path(f.filename).name != 'check.py']
    where = f' ({Path(frames[-1].filename).name}, line {frames[-1].lineno})' if frames else ''
    return f'{type(err).__name__}: {err}{where}'


def run_one(fn) -> BaseException | None:
    """Run one check with a time limit."""
    outcome: list[BaseException | None] = []

    def target():
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                fn()
            outcome.append(None)
        except BaseException as err:  # noqa: BLE001  (a check reports every kind of error)
            outcome.append(err)

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(LIMIT)
    if worker.is_alive():
        return TooSlow(f'still running after {LIMIT} seconds: look for a loop that never ends')
    return outcome[0]


def say(text: str = ''):
    OUT.write(text + '\n')


# ---------------------------------------------------------------- the checks for this task
# The checks for Task 5: Login Guard. They run the guard on a FakeClock, so a 15-minute lockout passes in an
# instant, and they write any log files in a temporary folder, so your own files stay as they are.
import json
from datetime import datetime, timedelta, timezone

DATA = HERE / 'data'
IST = timezone(timedelta(hours=5, minutes=30))
T0 = datetime(2026, 11, 18, 9, 0, tzinfo=IST)
IP, IP2 = '203.0.113.9', '198.51.100.7'
REPLAY_LOCKOUTS = {'admin': 1, 'kavya.nair': 1, 'meera.iyer': 1, 'rohan.das': 1}
REPLAY_BLOCKS = {'203.0.113.23': 1}


class Memory:
    """A log that keeps its events in a list, so the checks can read them."""

    def __init__(self):
        self.events = []

    def write(self, time, event, **fields):
        self.events.append({'time': time, 'event': event, **fields})
        return self.events[-1]

    def of(self, kind):
        return [e for e in self.events if e['event'] == kind]


def g():
    return load('guard')


def setup(policy=None):
    m = g()
    clock = m.FakeClock(T0)
    log = Memory()
    return m, m.LoginGuard(policy or m.Policy(), clock, log), clock, log


def practice():
    """(user name, password) from data/practice-login.txt."""
    lines = (DATA / 'practice-login.txt').read_text(encoding='utf-8').splitlines()
    pick = {k.strip(): v.strip() for k, _, v in (line.partition(':') for line in lines if ':' in line)}
    return pick['user name'], pick['password']


@check('The practice files are there, and Policy says 5 failures and 15 minutes (done for you)')
def _():
    for name in ['users.json', 'login-events.csv', 'guesses.txt', 'practice-login.txt']:
        expect((DATA / name).is_file(), f'data/{name} is missing')
    p = g().Policy()
    expect((p.max_failures, p.lockout_minutes, p.ip_max_failures, p.ip_window_minutes) == (5, 15, 20, 15),
           'the numbers in Policy changed: put them back to 5, 15, 20 and 15 before you run the checks')


@check('normalise_user(), FakeClock, seconds_left() and the practice accounts (done for you)')
def _():
    m = g()
    expect(m.normalise_user(' Asha.Kulkarni ') == 'asha.kulkarni', 'normalise_user() changed')
    clock = m.FakeClock(T0)
    clock.advance(seconds=90)
    expect(clock() == T0 + timedelta(seconds=90), 'FakeClock changed')
    expect(m.seconds_left(T0 + timedelta(seconds=0.2), T0) == 1 and m.seconds_left(T0, T0 + timedelta(seconds=5)) == 0,
           'seconds_left() changed')
    store = load('users').UserStore()
    user, password = practice()
    expect(len(store.names()) == 25, f'data/users.json should have 25 accounts, got {len(store.names())}')
    expect(store.verify(user, password), 'the password in data/practice-login.txt does not open its account')
    expect(not store.verify(user, password + 'x') and not store.verify('nobody.here', password),
           'verify() should say no to a wrong password and to a name with no account')


@check('delay_for(): no wait at first, then 1, 2, 4, 8 seconds, never more than max_delay')
def _():
    m = g()
    got = [m.delay_for(n) for n in range(8)]
    expect(got == [0, 0, 1, 2, 4, 8, 16, 30],
           f'for 0 to 7 failures expected [0, 0, 1, 2, 4, 8, 16, 30], got {short(got)}')
    policy = m.Policy(delay_from=1, first_delay=0.5, max_delay=3)
    got = [m.delay_for(n, policy) for n in range(5)]
    expect(got == [0, 0.5, 1, 2, 3], 'with delay_from=1, first_delay=0.5 and max_delay=3, expected '
                                     f'[0, 0.5, 1, 2, 3], got {short(got)}: use the policy passed in')


@check('check(): a name and an address with no failures may go ahead, and get no record')
def _():
    m, guard, clock, log = setup()
    d = guard.check('asha.kulkarni', IP)
    expect(isinstance(d, m.Decision) and d.allowed and d.reason == 'ok',
           f"expected Decision(allowed=True, reason='ok'), got {short(d, 90)}")
    expect(guard.users == {} and guard.ips == {}, 'check() made a record: only record_failure() should')
    expect(log.events == [], f'check() logged {short([e["event"] for e in log.events])} for a try that may go ahead')


@check('record_failure(): counts failures in a row per account, whatever the case or spaces')
def _():
    m, guard, clock, log = setup()
    guard.record_failure('Asha.Kulkarni', IP)
    clock.advance(seconds=10)
    guard.record_failure(' asha.kulkarni', IP2)
    record = guard.users.get('asha.kulkarni')
    expect(record is not None, f'expected a record under asha.kulkarni (use normalise_user()), got {short(list(guard.users))}')
    expect(record.failures == 2, f'expected 2 failures, got {short(record.failures)}')
    fails = log.of('failure')
    expect(len(fails) == 2 and fails[0].get('user') == 'asha.kulkarni' and fails[1].get('failures') == 2,
           f'expected two failure events, with user=asha.kulkarni and failures=1, then 2; got {short(fails, 110)}')


@check('record_failure(): the 5th failure in a row locks the account for exactly 15 minutes')
def _():
    m, guard, clock, log = setup()
    for _ in range(4):
        guard.record_failure('meera.iyer', IP)
        clock.advance(seconds=10)
    record = guard.users['meera.iyer']
    expect(record.locked_until is None, 'the account was locked before its 5th failure')
    guard.record_failure('meera.iyer', IP)
    expect(record.locked_until == clock() + timedelta(minutes=15),
           f'expected locked_until 15 minutes from now, got {short(record.locked_until)}')
    expect(record.lockouts == 1, f'expected lockouts 1, got {short(record.lockouts)}')
    lockouts = log.of('lockout')
    expect(len(lockouts) == 1 and lockouts[0].get('until') == record.locked_until,
           f'expected one lockout event with until= the end of the lockout, got {short(lockouts, 110)}')


@check('check(): a locked account is refused with the seconds left, then allowed when time is up')
def _():
    m, guard, clock, log = setup()
    for _ in range(5):
        guard.record_failure('meera.iyer', IP)
        clock.advance(seconds=10)
    d = guard.check('MEERA.IYER', IP2)
    expect(not d.allowed and d.reason == 'locked' and d.retry_after == 890,
           f"10 seconds into a 15-minute lockout, expected Decision(False, 'locked', 890), got {short(d, 90)}")
    refused = log.of('refused')
    expect(refused and refused[-1].get('reason') == 'account locked',
           "a refused try should be logged as 'refused' with reason='account locked'")
    clock.advance(seconds=889.5)
    d = guard.check('meera.iyer', IP)
    expect(not d.allowed and d.retry_after == 1, f'half a second before the end, expected 1 second left, got {short(d, 90)}')
    clock.advance(seconds=0.5)
    d = guard.check('meera.iyer', IP)
    expect(d.allowed, f'when the lockout ends the next try should be allowed, got {short(d, 90)}')
    expect(guard.users['meera.iyer'].failures == 0, 'when a lockout ends, the failures should start again from 0')


@check('check(): after 2 failures in a row the next try waits 1 second, then 2, then 4')
def _():
    m, guard, clock, log = setup()
    guard.record_failure('neel.joshi', IP)
    d = guard.check('neel.joshi', IP)
    expect(d.allowed, f'after 1 failure there should be no wait, got {short(d, 90)}')
    for failures, wait in [(2, 1), (3, 2), (4, 4)]:
        guard.record_failure('neel.joshi', IP)
        d = guard.check('neel.joshi', IP)
        expect(not d.allowed and d.reason == 'wait' and d.retry_after == wait,
               f"right after failure {failures}, expected Decision(False, 'wait', {wait}), got {short(d, 90)}")
        clock.advance(seconds=wait)
        d = guard.check('neel.joshi', IP)
        expect(d.allowed, f'{wait} seconds after failure {failures} the next try should be allowed, got {short(d, 90)}')
    expect(log.of('refused') and log.of('refused')[0].get('reason') == 'too soon',
           "a try during the wait should be logged as 'refused' with reason='too soon'")


@check("record_success(): clears the count and the wait, but not the address's failures")
def _():
    m, guard, clock, log = setup()
    for _ in range(3):
        guard.record_failure('riya.sethi', IP)
        clock.advance(seconds=10)
    guard.record_success('Riya.Sethi', IP)
    record = guard.users['riya.sethi']
    expect(record.failures == 0 and record.wait_until is None,
           f'expected failures 0 and wait_until None, got {record.failures} and {short(record.wait_until)}')
    expect(len(guard.ips[IP].failures) == 3, 'the address should keep its 3 failures after one success')
    after = log.of('success_after_failures')
    expect(len(after) == 1 and after[0].get('failures') == 3,
           f'expected one success_after_failures event with failures=3, got {short(after, 110)}')
    guard.record_success('riya.sethi', IP)
    guard.record_success('someone.new', IP)
    expect(len(log.of('success_after_failures')) == 1, 'a success with no failures before it should log nothing')
    expect('someone.new' not in guard.users, 'record_success() made a record for a name with no failures')


@check('record_failure(): 20 failures from one address, on any accounts, block it for 15 minutes')
def _():
    m, guard, clock, log = setup()
    for i in range(19):
        guard.record_failure(f'user{i:02d}', IP)
        clock.advance(seconds=5)
    expect(guard.check('user99', IP).allowed, 'after 19 failures the address should not be blocked yet')
    guard.record_failure('user19', IP)
    record = guard.ips.get(IP)
    expect(record is not None and record.blocked_until == clock() + timedelta(minutes=15),
           f'the 20th failure should block the address for 15 minutes, got {short(record and record.blocked_until)}')
    d = guard.check('someone.else', IP)
    expect(not d.allowed and d.reason == 'ip_blocked', f"expected Decision(False, 'ip_blocked', ...), got {short(d, 90)}")
    expect(guard.check('someone.else', IP2).allowed, 'another address should not be blocked')
    blocks = log.of('ip_block')
    expect(len(blocks) == 1 and blocks[0].get('ip') == IP and blocks[0].get('failures') == 20,
           f'expected one ip_block event with ip= and failures=20, got {short(blocks, 110)}')
    expect(all(r.locked_until is None for r in guard.users.values()), 'one failure per account should lock no account')


@check('record_failure(): the address count looks back only 15 minutes, and a block ends on time')
def _():
    m, guard, clock, log = setup()
    for i in range(19):
        guard.record_failure(f'user{i:02d}', IP)
        clock.advance(seconds=5)
    clock.advance(minutes=15)
    guard.record_failure('user19', IP)
    expect(guard.ips[IP].blocked_until is None, 'failures older than 15 minutes should not count towards a block')
    expect(len(guard.ips[IP].failures) == 1,
           f'the failures older than 15 minutes should be dropped from the list, but {len(guard.ips[IP].failures)} are there')
    for i in range(19):
        guard.record_failure(f'other{i:02d}', IP)
        clock.advance(seconds=1)
    expect(guard.ips[IP].blocked_until is not None, '20 failures in under a minute should block the address')
    clock.advance(minutes=15)
    expect(guard.check('user00', IP).allowed, 'the address should be allowed again when its 15 minutes are up')


@check('AuditLog.write(): one line of JSON per event, with the times in UTC')
def _():
    audit = load('audit')
    path = workdir() / 'audit.jsonl'
    log = audit.AuditLog(path, fresh=True)
    when = datetime(2026, 11, 18, 9, 12, 15, tzinfo=IST)
    got = log.write(when, 'lockout', user='meera.iyer', ip='203.0.113.50', failures=5,
                    until=when + timedelta(minutes=15))
    want = {'time': '2026-11-18T03:42:15Z', 'event': 'lockout', 'user': 'meera.iyer', 'ip': '203.0.113.50',
            'failures': 5, 'until': '2026-11-18T03:57:15Z'}
    lines = path.read_text(encoding='utf-8').splitlines()
    expect(len(lines) == 1, f'expected 1 line in the file, got {len(lines)}')
    try:
        back = json.loads(lines[0])
    except ValueError:
        raise AssertionError(f'the line is not JSON: {short(lines[0], 100)}') from None
    expect(back == want and list(back) == list(want), f'expected {short(want, 300)}, got {short(back, 300)}')
    expect(got == want, f'write() should return the dict it wrote, got {short(got, 100)}')
    log.write(when, 'failure', user='a', ip='b', failures=1)
    expect(len(path.read_text(encoding='utf-8').splitlines()) == 2, 'a second event should add a second line')


@check('AuditLog.write(): a line break in a name stays in its line, and a password is refused')
def _():
    audit = load('audit')
    path = workdir() / 'audit.jsonl'
    log = audit.AuditLog(path, fresh=True)
    when = datetime(2026, 11, 18, 9, 0, tzinfo=IST)
    sneaky = 'eve\n{"time": "2026-11-18T03:30:00Z", "event": "success"}' + chr(0x2028) + 'x' * 120
    log.write(when, 'failure', user=sneaky, ip=IP, failures=1)
    lines = path.read_text(encoding='utf-8').splitlines()
    expect(len(lines) == 1, f'a name with line breaks in it became {len(lines)} lines: use json.dumps() as it is, '
                            'with ensure_ascii left True')
    expect(json.loads(lines[0]).get('user') == sneaky[:100], 'the name should be kept as it was, cut to 100 characters')
    for name in ['password', 'new_passphrase']:
        try:
            log.write(when, 'failure', user='a', **{name: 'x'})
        except ValueError:
            continue
        raise AssertionError(f'a field named {name} should raise ValueError')
    expect(len(path.read_text(encoding='utf-8').splitlines()) == 1, 'nothing should be written when a field is refused')


@check('summarise(): wrong passwords, lockouts, blocks, refused tries, and who failed where')
def _():
    audit = load('audit')
    a, b, office = '203.0.113.100', '203.0.113.101', '192.0.2.10'
    events = [{'time': 'T1', 'event': 'failure', 'user': 'admin', 'ip': a, 'failures': 1},
              {'time': 'T2', 'event': 'failure', 'user': 'admin', 'ip': b, 'failures': 2},
              {'time': 'T3', 'event': 'failure', 'user': 'kiran.bose', 'ip': b, 'failures': 1},
              {'time': 'T4', 'event': 'lockout', 'user': 'admin', 'ip': b, 'failures': 5, 'until': 'U'},
              {'time': 'T5', 'event': 'refused', 'user': 'admin', 'ip': office, 'reason': 'account locked'},
              {'time': 'T6', 'event': 'refused', 'user': 'admin', 'ip': office, 'reason': 'account locked'},
              {'time': 'T7', 'event': 'ip_block', 'ip': b, 'failures': 20, 'until': 'U'},
              {'time': 'T8', 'event': 'refused', 'user': 'x', 'ip': b, 'reason': 'address blocked'},
              {'time': 'T9', 'event': 'something_new', 'user': 'x'}]
    s = audit.summarise(events)
    expect((s.events, s.first, s.last, s.failures) == (9, 'T1', 'T9', 3),
           f'expected 9 events from T1 to T9 and 3 failures, got {s.events}, {s.first!r}, {s.last!r}, {s.failures}')
    expect(dict(s.lockouts) == {'admin': 1} and dict(s.blocks) == {b: 1},
           f'expected lockouts {{admin: 1}} and blocks {{{b}: 1}}, got {short(dict(s.lockouts))} and {short(dict(s.blocks))}')
    expect(dict(s.refused) == {'account locked': 2, 'address blocked': 1}, f'refused: got {short(dict(s.refused), 100)}')
    expect(s.addresses_per_account == {'admin': {a, b}, 'kiran.bose': {b}},
           f'addresses_per_account: got {short(s.addresses_per_account, 100)}')
    expect(s.accounts_per_address == {a: {'admin'}, b: {'admin', 'kiran.bose'}},
           f'accounts_per_address: got {short(s.accounts_per_address, 100)}')
    empty = audit.summarise([])
    expect((empty.events, empty.first, empty.failures) == (0, '', 0), 'an empty log should give an empty summary')


@check('login(): the same answer for an unknown name and a wrong password, even while locked')
def _():
    login_mod, m, store = load('login'), g(), load('users').UserStore()
    clock = m.FakeClock(T0)
    guard = m.LoginGuard(m.Policy(), clock, Memory())
    user, password = practice()
    a = login_mod.login(store, guard, 'nobody.here', IP, 'guess one')
    clock.advance(seconds=5)
    b = login_mod.login(store, guard, user, IP, 'guess one')
    expect(a == b == ('wrong', login_mod.WRONG),
           f'an unknown name and a wrong password should get the same answer, got {short(a)} and {short(b)}')
    for _ in range(4):
        clock.advance(seconds=10)
        login_mod.login(store, guard, user, IP, 'guess two')
    clock.advance(seconds=10)
    right = login_mod.login(store, guard, user, IP, password)
    wrong = login_mod.login(store, guard, user, IP, 'guess three')
    expect(right[0] == 'locked' and right == wrong,
           f'while locked, the right password and a wrong one should get the same refusal: {short(right)}, {short(wrong)}')
    clock.advance(minutes=16)
    expect(login_mod.login(store, guard, user, IP, password)[0] == 'ok', 'after the lockout the right password should work')


@check('attack.py and the replay: lockouts stop the brute force, a block stops the spray')
def _():
    attack = load('attack')
    folder = workdir()
    brute = attack.run('brute', str(folder / 'brute.jsonl'))
    out, (lockouts, blocks) = brute['with']
    expect(brute['without'][0].broken == ['asha.kulkarni'],
           'without the guard the brute force should find the password: was data/guesses.txt changed?')
    expect(not out.broken and out.checked <= 25 and lockouts >= 3,
           'an hour of brute force with the guard should check at most 25 guesses, lock the account 3 times or more '
           f'and get in nowhere: got {out.checked} checked, {lockouts} lockouts, broken into {short(out.broken)}')
    out, (lockouts, blocks) = attack.run('spray', str(folder / 'spray.jsonl'))['with']
    expect(not out.broken and blocks == 1 and out.checked == 20,
           'the spray should be blocked after 20 wrong passwords and get in nowhere: got '
           f'{out.checked} checked, {blocks} blocks, broken into {short(out.broken)}')
    login_mod, m = load('login'), g()
    clock = m.FakeClock(T0)
    guard = m.LoginGuard(m.Policy(), clock, Memory())
    login_mod.replay(DATA / 'login-events.csv', guard, clock)
    lockouts = {user: r.lockouts for user, r in guard.users.items() if r.lockouts}
    blocks = {ip: r.blocks for ip, r in guard.ips.items() if r.blocks}
    expect(lockouts == REPLAY_LOCKOUTS, f'replaying data/login-events.csv, expected lockouts {short(REPLAY_LOCKOUTS, 120)}, '
                                        f'got {short(lockouts, 120)}')
    expect(blocks == REPLAY_BLOCKS, f'replaying data/login-events.csv, expected blocks {REPLAY_BLOCKS}, got {short(blocks, 90)}')

# ---------------------------------------------------------------- run them
if __name__ == '__main__':
    say('Checking your code\n')
    for name, fn in CHECKS:
        err = run_one(fn)
        results.append(err is None)
        say(f'  {"PASS" if err is None else "FAIL"}  {name}')
        if err is not None:
            say(f'        {explain(err)}')
    passed = sum(results)
    say(f'\n{passed} of {len(results)} checks passed.')
    if passed == len(results):
        say('Your code does everything the checker tests. Now work through the test plan in the guide.')
    OUT.flush()
    os._exit(0 if passed == len(results) else 1)
