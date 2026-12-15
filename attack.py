"""attack.py: a simulated attack on the practice accounts, once without Login Guard and once with it.

    python attack.py            brute force: one account, a list of 1,000 guesses, one try every 2 seconds
    python attack.py --spray    password spraying: two common passwords tried on every account

Nothing goes over a network: the attack calls login() directly, and a FakeClock runs an hour of tries in
a few seconds. The run with the guard writes a fresh audit log each time: audit-brute-force.jsonl, or
audit-spray.jsonl with --spray. This file is done: it is how you test your guard against the kind of loop
an attacker runs.
"""
from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from audit import AuditLog
from guard import Decision, FakeClock, LoginGuard, Policy
from login import login
from users import UserStore

HERE = Path(__file__).resolve().parent
TARGET = 'asha.kulkarni'              # the account the brute force goes after
ATTACKER = '203.0.113.50'             # addresses from a range kept for examples (RFC 5737)
SPRAYER = '203.0.113.23'
SPRAY = ['Spring2026!', 'Welcome@123']
START = datetime(2026, 11, 18, 3, 30, tzinfo=timezone.utc)
LOGS = {'brute': 'audit-brute-force.jsonl', 'spray': 'audit-spray.jsonl'}


class NoGuard:
    """No rules at all: every try is checked. The baseline the guard is compared with."""
    users: dict = {}
    ips: dict = {}

    def check(self, user, ip) -> Decision:
        return Decision(True, 'ok')

    def record_failure(self, user, ip) -> None:
        pass

    def record_success(self, user, ip) -> None:
        pass


@dataclass
class Outcome:
    tries: int = 0                  # tries the attacker sent
    checked: int = 0                # tries whose password was checked
    refused: int = 0                # tries the guard refused before any check
    found_at: float | None = None   # seconds into the attack when a password was right
    guess: int | None = None        # which guess was right (brute force)
    broken: list = field(default_factory=list)   # accounts broken into


def brute_force(guard, clock: FakeClock, store: UserStore, guesses: list[str], every: int = 2,
                hours: float = 1.0) -> Outcome:
    """One address tries the guesses on TARGET, one try every few seconds, for up to some hours. A
    refused try is sent again with the same guess, as a real attack script would."""
    out, i = Outcome(), 0
    start = clock().timestamp()
    while i < len(guesses) and clock().timestamp() < start + hours * 3600:
        out.tries += 1
        status, _ = login(store, guard, TARGET, ATTACKER, guesses[i])
        if status == 'ok':
            out.checked += 1
            out.found_at, out.guess, out.broken = clock().timestamp() - start, i + 1, [TARGET]
            break
        if status == 'wrong':
            out.checked += 1
            i += 1
        else:
            out.refused += 1
        clock.advance(seconds=every)
    return out


def spray(guard, clock: FakeClock, store: UserStore, every: int = 1) -> Outcome:
    """One address tries each common password on every account, one try a second."""
    out = Outcome()
    start = clock().timestamp()
    for password in SPRAY:
        for user in store.names():
            out.tries += 1
            status, _ = login(store, guard, user, SPRAYER, password)
            if status in ('ok', 'wrong'):
                out.checked += 1
            else:
                out.refused += 1
            if status == 'ok':
                out.broken.append(user)
                out.found_at = out.found_at or clock().timestamp() - start
            clock.advance(seconds=every)
    return out


def counts(guard) -> tuple[int, int]:
    """(lockouts, address blocks) the guard made."""
    return (sum(r.lockouts for r in guard.users.values()), sum(r.blocks for r in guard.ips.values()))


def minutes(seconds: float) -> str:
    return f'{int(seconds // 60)} min {int(seconds % 60)} s'


def run(mode: str, log_path: str | None = None) -> dict[str, tuple[Outcome, tuple[int, int]]]:
    """Run the attack without and with the guard; return {'without': ..., 'with': ...}."""
    store = UserStore()
    guesses = (HERE / 'data' / 'guesses.txt').read_text(encoding='utf-8').split('\n')
    guesses = [g for g in guesses if g]
    results = {}
    for name in ('without', 'with'):
        clock = FakeClock(START)
        if name == 'with':
            guard = LoginGuard(Policy(), clock, AuditLog(log_path or LOGS[mode], fresh=True))
        else:
            guard = NoGuard()
        out = brute_force(guard, clock, store, guesses) if mode == 'brute' else spray(guard, clock, store)
        results[name] = (out, counts(guard))
    return results


def show(mode: str, results: dict, guesses: int) -> None:
    if mode == 'brute':
        print(f'Brute force on {TARGET} from {ATTACKER}: one try every 2 seconds for up to an hour,')
        print(f'working through {guesses:,} guesses\n')
        print(f'{"":20}{"Tries":>7}{"Checked":>9}{"Refused":>9}{"Lockouts":>10}  Password found')
    else:
        print(f'Password spraying from {SPRAYER}: {len(SPRAY)} common passwords on every account,')
        print('one try a second\n')
        print(f'{"":20}{"Tries":>7}{"Checked":>9}{"Refused":>9}{"Blocks":>10}  Accounts broken into')
    for name in ('without', 'with'):
        out, (lockouts, blocks) = results[name]
        if mode == 'brute':
            found = f'yes, guess {out.guess} after {minutes(out.found_at)}' if out.broken else 'no'
            extra = lockouts
        else:
            found = ', '.join(out.broken) or 'none'
            extra = blocks
        print(f'{name.capitalize() + " the guard":20}{out.tries:>7,}{out.checked:>9,}{out.refused:>9,}{extra:>10,}  {found}')
    base, guarded = results['without'][0], results['with'][0]
    if mode == 'brute' and base.guess and not guarded.broken and guarded.checked:
        hours = base.guess / guarded.checked
        print(f'\nWith the guard, reaching guess {base.guess} would take about {hours:.0f} hours.')
    print(f'Audit log of the run with the guard: {LOGS[mode]}')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Simulate an attack on the practice accounts.')
    parser.add_argument('--spray', action='store_true', help='password spraying instead of brute force')
    args = parser.parse_args(argv)
    mode = 'spray' if args.spray else 'brute'
    results = run(mode)
    guesses = sum(1 for g in (HERE / 'data' / 'guesses.txt').read_text(encoding='utf-8').split('\n') if g)
    show(mode, results, guesses)
    return 0


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())
