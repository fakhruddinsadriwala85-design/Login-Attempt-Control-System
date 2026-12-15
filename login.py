"""login.py: Login Guard in front of the practice accounts.

    python login.py                                   sign in by hand, as many times as you like
    python login.py --lockout-minutes 1               the same, with 1-minute lockouts to try by hand
    python login.py --replay data/login-events.csv    replay a made-up day of sign-ins through the guard

Each event goes into an audit log as one line. Signing in by hand adds to audit.jsonl; a replay starts a
fresh audit-replay.jsonl, so it gives the same numbers every time. --log chooses another name. This file
is done: your work is in guard.py and audit.py.
"""
from __future__ import annotations

import argparse
import csv
import getpass
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from audit import AuditLog
from guard import FakeClock, LoginGuard, Policy, utc_now
from users import UserStore

WRONG = 'Wrong user name or password.'
REFUSED = {
    'locked': 'Too many wrong passwords: this account is locked. Try again in {time}.',
    'ip_blocked': 'Too many wrong passwords from your network. Try again in {time}.',
    'wait': 'Too many tries. Wait {time}, then try again.',
}


def human_time(seconds: int) -> str:
    if seconds < 60:
        return f'{seconds} second' + ('' if seconds == 1 else 's')
    minutes = -(-seconds // 60)                     # rounded up: 61 seconds is "2 minutes"
    return f'{minutes} minute' + ('' if minutes == 1 else 's')


def login(store: UserStore, guard: LoginGuard, user: str, ip: str, password: str) -> tuple[str, str]:
    """One sign-in, the way a website would do it: ask the guard first, check the password only if it
    says yes, then tell the guard what happened. Returns (status, message): status is 'ok', 'wrong', or
    the guard's reason for refusing ('locked', 'ip_blocked' or 'wait').
    The message for a wrong password is the same whether or not the account exists, and a refusal is
    decided before the password is checked, so it says nothing about whether the password was right."""
    decision = guard.check(user, ip)
    if not decision.allowed:
        return decision.reason, REFUSED[decision.reason].format(time=human_time(decision.retry_after))
    if store.verify(user, password):
        guard.record_success(user, ip)
        return 'ok', 'Signed in.'
    guard.record_failure(user, ip)
    return 'wrong', WRONG


def replay(path, guard: LoginGuard, clock: FakeClock) -> Counter:
    """Feed each row of a login-events file through the guard at its own time. The file says whether
    each try had the right password (password_ok), so no password is needed or kept."""
    outcomes = Counter()
    with open(path, encoding='utf-8', newline='') as f:
        for row in csv.DictReader(f):
            clock.set(datetime.fromisoformat(row['time']))
            decision = guard.check(row['username'], row['ip'])
            if not decision.allowed:
                outcomes[decision.reason] += 1
            elif row['password_ok'] == 'yes':
                guard.record_success(row['username'], row['ip'])
                outcomes['ok'] += 1
            else:
                guard.record_failure(row['username'], row['ip'])
                outcomes['wrong'] += 1
    return outcomes


def show_replay(path: str, guard: LoginGuard, outcomes: Counter, log: str) -> None:
    lockouts = sorted(user for user, r in guard.users.items() for _ in range(r.lockouts))
    blocks = sorted(ip for ip, r in guard.ips.items() for _ in range(r.blocks))
    print(f'Replayed {sum(outcomes.values()):,} sign-in tries from {Path(path).as_posix()}\n')
    for label, key in [('Signed in', 'ok'), ('Wrong password', 'wrong'), ('Refused: account locked', 'locked'),
                       ('Refused: address blocked', 'ip_blocked'), ('Refused: too soon', 'wait')]:
        print(f'  {label:<26}{outcomes[key]:>6,}')
    print(f'\n  Lockouts   {len(lockouts)}: {", ".join(lockouts) or "none"}')
    print(f'  Blocks     {len(blocks)}: {", ".join(blocks) or "none"}')
    print(f'  Audit log  {log}')


def by_hand(store: UserStore, guard: LoginGuard) -> None:
    print('Sign in to a practice account: data/practice-login.txt has one. An empty user name stops.')
    while True:
        user = input('\nUser name: ').strip()
        if not user:
            return
        status, message = login(store, guard, user, '127.0.0.1', getpass.getpass('Password: '))
        print(message)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Sign in through Login Guard, or replay a day of sign-ins.')
    parser.add_argument('--replay', metavar='CSV', help='replay a login-events file, such as data/login-events.csv')
    parser.add_argument('--log', help='the audit log to write (default audit-replay.jsonl for --replay, '
                                      'audit.jsonl by hand)')
    parser.add_argument('--lockout-minutes', type=int, default=Policy().lockout_minutes,
                        help='how long a lockout lasts (default 15)')
    args = parser.parse_args(argv)
    if args.lockout_minutes < 1:
        print('Cannot start: --lockout-minutes must be 1 or more.')
        return 1
    policy = Policy(lockout_minutes=args.lockout_minutes)
    if args.replay:
        log_path = args.log or 'audit-replay.jsonl'
        clock = FakeClock(utc_now())
        guard = LoginGuard(policy, clock, AuditLog(log_path, fresh=True))
        try:
            outcomes = replay(args.replay, guard, clock)
        except FileNotFoundError:
            print(f'Cannot replay: there is no file at {args.replay}')
            return 1
        except (KeyError, ValueError) as err:
            print(f'Cannot replay {args.replay}: each row needs time, username, ip and password_ok ({err}).')
            return 1
        show_replay(args.replay, guard, outcomes, log_path)
        return 0
    try:
        by_hand(UserStore(), LoginGuard(policy, utc_now, AuditLog(args.log or 'audit.jsonl')))
    except (KeyboardInterrupt, EOFError):
        print()
    return 0


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())
