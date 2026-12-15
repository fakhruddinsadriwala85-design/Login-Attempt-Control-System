# Login Guard

A sign-in guard that slows and then stops password guessing: short waits after wrong passwords, a 15-minute lockout after 5 in a row, address blocks against password spraying, and an audit log of every decision.

**Built for:** Workora Cyber Security, Task 5 (Login Attempt Control System)

![The tool running in a terminal](screenshot.png)

![Manual Account Lockout Test](screenshot-lockout.png)

![All Checks Passed](screenshot-checks.png)

## What it does

- Counts wrong passwords in a row for each account, whatever the capitals or spaces in the name
- Makes the next try wait 1, 2, then 4 seconds, and locks the account for 15 minutes at the 5th
- Blocks an address after 20 wrong passwords in 15 minutes on any accounts, which stops password spraying
- Decides before the password is checked, so a refusal gives nothing away, even to the right password
- Writes every failure, refusal, lockout and block to an audit log: one JSON line each, in UTC, never with a password
- Tested against a simulated brute-force loop: the password at guess 400 falls in 13 minutes without the guard, and would take about 20 hours with it

## Run it

1. Install Python 3.10 or newer.
2. Nothing to install: Python 3.10 or newer is enough.
3. Test it against a brute-force loop: `python attack.py`, and against password spraying: `python attack.py --spray`.
4. Replay a made-up day of sign-ins: `python login.py --replay data/login-events.csv`, then summarise its log: python audit.py audit-replay.jsonl --out audit-summary.txt
5. Sign in by hand with the practice account in data/practice-login.txt: `python login.py --lockout-minutes 1`.
6. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- I tested brute-force protection, password spraying, replayed practice sign-ins and manually tested account lockout.

## Test logs

audit-brute-force.jsonl, audit-spray.jsonl and audit-replay.jsonl are the audit logs of the three test runs, one JSON line for each event. audit-summary.txt is the summary of the replay. Every account, address and sign-in in them is made up, and no password is in any of them.

## What this project taught me

I learned about login security, failed login tracking, account lockouts and IP blocking. I also learned how to create audit logs and test security features using Python.

## Security Rules

| Rule | Action |
|---|---|
| 2nd consecutive failure | Wait 1 second |
| 3rd consecutive failure | Wait 2 seconds |
| 4th consecutive failure | Wait 4 seconds |
| 5th consecutive failure | 15-minute account lockout |
| 20 failures from one address within 15 minutes | 15-minute IP block |

## Limitations

Login Guard cannot prevent someone from signing in with a stolen or already-known password.