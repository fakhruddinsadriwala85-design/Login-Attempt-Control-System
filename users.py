"""users.py: the practice accounts (done for you).

data/users.json holds 25 made-up accounts. For each one it keeps a 16-byte salt of its own and the
PBKDF2-HMAC-SHA256 hash of the password, never the password itself (a real server makes each salt with
secrets.token_bytes(16); these are fixed so the practice files come out the same every time). verify() compares hashes in constant time, and does the
same work for a name that has no account, so the time an answer takes does not tell anyone which names
exist. The practice hashes use 10,000 rounds so that attack.py runs in seconds; a real server uses
600,000 or more.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from guard import normalise_user

HERE = Path(__file__).resolve().parent


class UserStore:
    def __init__(self, path=HERE / 'data' / 'users.json'):
        data = json.loads(Path(path).read_text(encoding='utf-8'))
        self.rounds = int(data['rounds'])
        self.accounts = {normalise_user(name): (bytes.fromhex(a['salt']), bytes.fromhex(a['hash']))
                         for name, a in data['accounts'].items()}
        salt = bytes(16)
        self._nobody = (salt, hashlib.pbkdf2_hmac('sha256', b'no account has this', salt, self.rounds))

    def names(self) -> list[str]:
        return sorted(self.accounts)

    def __contains__(self, name: str) -> bool:
        return normalise_user(name) in self.accounts

    def verify(self, name: str, password: str) -> bool:
        """True only for an account that exists and its right password."""
        key = normalise_user(name)
        salt, want = self.accounts.get(key, self._nobody)
        got = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, self.rounds)
        return hmac.compare_digest(got, want) and key in self.accounts
