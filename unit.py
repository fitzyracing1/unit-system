#!/usr/bin/env python3
"""unit.py -- System on a Unit.

The whole system is this one file. Standard library only, no install step: copy it anywhere and run
    python unit.py <command>        (try: python unit.py help)
or import it:  import unit; u = unit.Unit("home-dir"); u.run("set a 1")

A system on a chip puts CPU, memory, I/O and a bus on one die. System on an Agent puts a planner, memory+skills,
connectors and a bus/router in one agent. A system on a UNIT puts the same four parts in one unit of code:

    Kernel      (processor)   parses a line, chains steps with "then", runs verbs, runs skills
    Store       (memory)      key-value memory + named skills, kept in a hash-chained append-only journal
    Connectors  (I/O)         echo, a sandboxed file connector, a clock
    Bus         (router)      routes verbs to handlers and fires add-on hooks around every step

State can be sealed into a signed snapshot (Ed25519 in pure Python, or HMAC-SHA256) that records the sha256 of
this very file, and the unit can clone itself byte-for-byte. Unaudited learning code: do not guard real secrets.
"""
from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, NamedTuple

__version__ = "0.1.0"
SNAPSHOT_FORMAT = "unit-snapshot/1"
KEY_RE = re.compile(r"[A-Za-z0-9_.:/-]{1,64}\Z")
NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}\Z")
FILE_RE = re.compile(r"[A-Za-z0-9_.-][A-Za-z0-9_./-]{0,127}\Z")
MAX_VALUE, MAX_KEYS, MAX_SKILLS, MAX_STEPS, MAX_DEPTH, MAX_FILE = 1024, 1024, 64, 16, 4, 65536
MAX_LINE = 4096


class UnitError(Exception):
    """Any refusal: bad input, failed verification, tamper detected."""


# ----------------------------------------------------------------------------------------------------------------
# hashing, canonical JSON
# ----------------------------------------------------------------------------------------------------------------
def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


GENESIS = sha256_hex(b"unit/genesis/v1")


# ----------------------------------------------------------------------------------------------------------------
# Ed25519, pure Python (RFC 8032). Not constant-time, not audited; ~ms per operation.
# ----------------------------------------------------------------------------------------------------------------
_P = 2**255 - 19
_Q = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _padd(a: tuple, b: tuple) -> tuple:
    A = (a[1] - a[0]) * (b[1] - b[0]) % _P
    B = (a[1] + a[0]) * (b[1] + b[0]) % _P
    C = 2 * a[3] * b[3] * _D % _P
    D = 2 * a[2] * b[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _pmul(s: int, pt: tuple) -> tuple:
    r = (0, 1, 1, 0)
    while s:
        if s & 1:
            r = _padd(r, pt)
        pt = _padd(pt, pt)
        s >>= 1
    return r


def _peq(a: tuple, b: tuple) -> bool:
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _penc(pt: tuple) -> bytes:
    zi = pow(pt[2], _P - 2, _P)
    x, y = pt[0] * zi % _P, pt[1] * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _pdec(s: bytes) -> tuple:
    if len(s) != 32:
        raise ValueError("point must be 32 bytes")
    y = int.from_bytes(s, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("non-canonical point")
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _I % _P
    if (x * x - x2) % _P:
        raise ValueError("point not on curve")
    if x == 0 and sign:
        raise ValueError("bad sign bit")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, x * y % _P)


_BY = 4 * pow(5, _P - 2, _P) % _P
_BASE: tuple | None = None


def _base() -> tuple:
    global _BASE
    if _BASE is None:
        _BASE = _pdec(_BY.to_bytes(32, "little"))  # sign bit 0 => even x: the RFC 8032 base point
    return _BASE


def _expand(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little"), h[32:]


def ed25519_public(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    return _penc(_pmul(_expand(seed)[0], _base()))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = _expand(seed)
    pub = _penc(_pmul(a, _base()))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _Q
    R = _penc(_pmul(r, _base()))
    k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _Q
    return R + ((r + k * a) % _Q).to_bytes(32, "little")


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(sig) != 64 or len(pub) != 32:
            return False
        A, R = _pdec(pub), _pdec(sig[:32])
        S = int.from_bytes(sig[32:], "little")
        if S >= _Q:
            return False
        k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _Q
        return _peq(_pmul(S, _base()), _padd(R, _pmul(k, A)))
    except ValueError:
        return False


def hmac_sign(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def hmac_key_id(key: bytes) -> str:
    return sha256_hex(b"unit/hmac-keyid\n" + key)[:16]


def pub_id(pub: bytes) -> str:
    return sha256_hex(pub)[:16]


# ----------------------------------------------------------------------------------------------------------------
# source identity: the unit knows its own hash and can copy itself
# ----------------------------------------------------------------------------------------------------------------
def source_bytes() -> bytes:
    try:
        return Path(__file__).read_bytes()
    except OSError as e:
        raise UnitError(f"cannot read own source: {e}")


def source_sha256() -> str:
    return sha256_hex(source_bytes())


def atomic_write(path: Path, data: bytes, mode: int = 0o644, exclusive: bool = False) -> None:
    path = Path(path)
    if exclusive and path.exists():
        raise UnitError(f"{path} already exists")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".unit-tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def imported_modules(source: str) -> set[str]:
    mods: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mods.add(node.module.split(".")[0])
    return mods


# ----------------------------------------------------------------------------------------------------------------
# Store: key-value memory + skills, kept in a hash-chained append-only journal (journal.jsonl)
# ----------------------------------------------------------------------------------------------------------------
def entry_hash(prev: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return sha256_hex(prev.encode("ascii") + b"\n" + canonical(body))


def check_key(key: str) -> str:
    if not isinstance(key, str) or not KEY_RE.match(key):
        raise UnitError("bad key (use 1-64 chars of A-Z a-z 0-9 _ . : / -)")
    return key


def check_value(value: str) -> str:
    if not isinstance(value, str) or len(value) > MAX_VALUE or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise UnitError(f"bad value (max {MAX_VALUE} printable chars, no control characters)")
    return value


def apply_entry(kv: dict, skills: dict, e: dict) -> None:
    """Apply one journal entry to (kv, skills). Used by live writes and by replay, so both validate identically."""
    op, a = e.get("op"), e.get("a")
    if not isinstance(a, list) or not all(isinstance(x, (str, list)) for x in a):
        raise UnitError("malformed journal entry")
    if op == "set" and len(a) == 2:
        check_key(a[0]), check_value(a[1])
        if a[0] not in kv and len(kv) >= MAX_KEYS:
            raise UnitError(f"memory full ({MAX_KEYS} keys)")
        kv[a[0]] = a[1]
    elif op == "del" and len(a) == 1:
        if a[0] not in kv:
            raise UnitError("no such key")
        del kv[a[0]]
    elif op == "skill" and len(a) == 2 and isinstance(a[1], list):
        if not NAME_RE.match(a[0]) or not 1 <= len(a[1]) <= MAX_STEPS or not all(isinstance(s, str) and s for s in a[1]):
            raise UnitError("bad skill")
        if a[0] not in skills and len(skills) >= MAX_SKILLS:
            raise UnitError(f"skill library full ({MAX_SKILLS})")
        skills[a[0]] = list(a[1])
    elif op == "unskill" and len(a) == 1:
        if a[0] not in skills:
            raise UnitError("no such skill")
        del skills[a[0]]
    else:
        raise UnitError(f"unknown journal op {op!r}")


def verify_chain(entries: list) -> str:
    """Check seq numbers and the hash chain; return the head hash."""
    prev = GENESIS
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or e.get("seq") != i + 1 or e.get("hash") != entry_hash(prev, e):
            raise UnitError(f"journal chain broken at entry {i + 1}")
        prev = e["hash"]
    return prev


def replay(entries: list) -> tuple[dict, dict, str]:
    head = verify_chain(entries)
    kv: dict = {}
    skills: dict = {}
    for e in entries:
        apply_entry(kv, skills, e)
    return kv, skills, head


def state_digest(kv: dict, skills: dict) -> str:
    return sha256_hex(canonical({"kv": kv, "skills": skills}))


class Store:
    def __init__(self, home: Path):
        self.path = home / "journal.jsonl"
        self.entries: list[dict] = []
        self.kv: dict = {}
        self.skills: dict = {}
        self.head = GENESIS
        self._size = 0
        self.load()

    def load(self) -> None:
        entries: list[dict] = []
        if self.path.exists():
            raw = self.path.read_bytes()
            for n, line in enumerate(raw.split(b"\n")):
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except ValueError:
                    raise UnitError(f"journal line {n + 1} is not JSON")
            self._size = len(raw)
        self.kv, self.skills, self.head = replay(entries)
        self.entries = entries

    def append(self, op: str, *args: Any) -> dict:
        if self.path.exists() and self.path.stat().st_size != self._size:
            raise UnitError("journal changed on disk behind this unit; reopen it")
        e = {"seq": len(self.entries) + 1, "op": op, "a": list(args)}
        apply_entry(self.kv.copy(), {k: list(v) for k, v in self.skills.items()}, e)  # validate before touching state
        e["hash"] = entry_hash(self.head, e)
        line = canonical(e) + b"\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "ab") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        self._size += len(line)
        apply_entry(self.kv, self.skills, e)
        self.entries.append(e)
        self.head = e["hash"]
        return e

    def digest(self) -> str:
        return state_digest(self.kv, self.skills)

    def replace_with(self, entries: list) -> None:
        raw = b"".join(canonical(e) + b"\n" for e in entries)
        if self.path.exists() and self.entries:
            self.path.rename(self.path.with_name(f"journal.{self.head[:12]}.replaced"))
        atomic_write(self.path, raw, 0o600)
        self.load()


# ----------------------------------------------------------------------------------------------------------------
# Keyring: one Ed25519 seed + one HMAC key, local to the home dir (unit.key, mode 0600). Never printed.
# ----------------------------------------------------------------------------------------------------------------
class Keyring:
    def __init__(self, home: Path):
        self.path = home / "unit.key"
        if self.path.exists():
            d = json.loads(self.path.read_text())
            self._seed, self._hmac = bytes.fromhex(d["ed25519_seed"]), bytes.fromhex(d["hmac_key"])
            if len(self._seed) != 32 or len(self._hmac) != 32:
                raise UnitError("unit.key is malformed")
        else:
            self._seed, self._hmac = secrets.token_bytes(32), secrets.token_bytes(32)
            doc = {"ed25519_seed": self._seed.hex(), "hmac_key": self._hmac.hex()}
            atomic_write(self.path, json.dumps(doc).encode(), 0o600)
        self.public = ed25519_public(self._seed)

    def sign(self, scheme: str, msg: bytes) -> tuple[str, str]:
        """Return (signer id, signature hex)."""
        if scheme == "ed25519":
            return self.public.hex(), ed25519_sign(self._seed, msg).hex()
        if scheme == "hmac":
            return hmac_key_id(self._hmac), hmac_sign(self._hmac, msg).hex()
        raise UnitError("scheme must be ed25519 or hmac")

    def check_own(self, scheme: str, signer: str, msg: bytes, sig: str) -> bool:
        """Verify against THIS home's key (pinned)."""
        if scheme == "ed25519":
            return signer == self.public.hex() and ed25519_verify(self.public, msg, bytes.fromhex(sig))
        if scheme == "hmac":
            return signer == hmac_key_id(self._hmac) and hmac.compare_digest(bytes.fromhex(sig), hmac_sign(self._hmac, msg))
        return False


# ----------------------------------------------------------------------------------------------------------------
# signed snapshots
# ----------------------------------------------------------------------------------------------------------------
def snapshot_message(body: dict) -> bytes:
    return SNAPSHOT_FORMAT.encode() + b"\n" + canonical(body)


def make_snapshot(store: Store, keys: Keyring, scheme: str = "ed25519") -> dict:
    body = {
        "unit": {"version": __version__, "sha256": source_sha256()},
        "entries": len(store.entries),
        "head": store.head,
        "state_digest": store.digest(),
        "journal": store.entries,
    }
    signer, sig = keys.sign(scheme, snapshot_message(body))
    return {"format": SNAPSHOT_FORMAT, "scheme": scheme, "signer": signer, "sig": sig, "body": body}


def verify_snapshot(doc: Any, keys: Keyring, pubkey: str | None = None, unpinned: bool = False) -> dict:
    """Verify signature (pinned to a trusted key unless unpinned), chain, and replayed state. Returns a summary."""
    try:
        if not isinstance(doc, dict) or doc.get("format") != SNAPSHOT_FORMAT:
            raise UnitError("not a unit snapshot")
        body, scheme, signer, sig = doc["body"], doc["scheme"], doc["signer"], doc["sig"]
        msg = snapshot_message(body)
        if scheme not in ("ed25519", "hmac") or not isinstance(sig, str) or not isinstance(signer, str):
            raise UnitError("bad snapshot header")
        if pubkey is not None:
            if scheme != "ed25519" or signer != pubkey.lower():
                raise UnitError("signer is not the pinned public key")
            if not ed25519_verify(bytes.fromhex(signer), msg, bytes.fromhex(sig)):
                raise UnitError("bad signature")
        elif unpinned:
            if scheme != "ed25519":
                raise UnitError("an hmac snapshot can only be checked with the key that made it (cannot be unpinned)")
            if not ed25519_verify(bytes.fromhex(signer), msg, bytes.fromhex(sig)):
                raise UnitError("bad signature")
        elif not keys.check_own(scheme, signer, msg, sig):
            raise UnitError("bad signature or signer is not this unit's key")
        kv, skills, head = replay(body["journal"])
        if head != body["head"] or len(body["journal"]) != body["entries"] or state_digest(kv, skills) != body["state_digest"]:
            raise UnitError("snapshot contents do not match its signed digests")
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise UnitError(f"malformed snapshot ({type(e).__name__})")
    return {
        "scheme": scheme,
        "signer": signer if scheme == "hmac" else pub_id(bytes.fromhex(signer)),
        "entries": body["entries"],
        "head": head,
        "same_build": body["unit"]["sha256"] == source_sha256(),
        "journal": body["journal"],
    }


# ----------------------------------------------------------------------------------------------------------------
# Connectors (I/O)
# ----------------------------------------------------------------------------------------------------------------
class FileConnector:
    """Reads and writes plain files, confined to <home>/files. Not part of the signed state."""

    def __init__(self, home: Path):
        self.root = home / "files"

    def resolve(self, name: str) -> Path:
        if not FILE_RE.match(name) or ".." in name.split("/"):
            raise UnitError("bad file name")
        self.root.mkdir(parents=True, exist_ok=True)
        p = (self.root / name)
        root = self.root.resolve()
        if root not in p.resolve().parents:
            raise UnitError("path escapes the file sandbox")
        return p

    def read(self, name: str) -> str:
        p = self.resolve(name)
        if not p.is_file():
            raise UnitError("no such file")
        data = p.read_bytes()
        if len(data) > MAX_FILE:
            raise UnitError("file too large")
        return data.decode("utf-8", "replace")

    def write(self, name: str, text: str) -> int:
        p = self.resolve(name)
        data = text.encode()
        if len(data) > MAX_FILE:
            raise UnitError("file too large")
        atomic_write(p, data, 0o644)
        return len(data)

    def names(self) -> list[str]:
        if not self.root.is_dir():
            return []
        return sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file() and not p.is_symlink())


# ----------------------------------------------------------------------------------------------------------------
# safe calculator (ast whitelist, no eval)
# ----------------------------------------------------------------------------------------------------------------
def calc(expr: str) -> int | float:
    import operator as op

    binops = {ast.Add: op.add, ast.Sub: op.sub, ast.Mult: op.mul, ast.Div: op.truediv, ast.FloorDiv: op.floordiv, ast.Mod: op.mod, ast.Pow: op.pow}
    funcs = {"abs": abs, "min": min, "max": max, "round": round}

    def ev(n: ast.AST) -> Any:
        if isinstance(n, ast.Expression):
            return ev(n.body)
        if isinstance(n, ast.Constant) and type(n.value) in (int, float):
            return n.value
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.UAdd, ast.USub)):
            v = ev(n.operand)
            return v if isinstance(n.op, ast.UAdd) else -v
        if isinstance(n, ast.BinOp) and type(n.op) in binops:
            a, b = ev(n.left), ev(n.right)
            if isinstance(n.op, ast.Pow) and (abs(b) > 1000 or (isinstance(a, int) and isinstance(b, int) and b > 0 and a.bit_length() * b > 4096)):
                raise UnitError("exponent too large")
            try:
                return binops[type(n.op)](a, b)
            except ZeroDivisionError:
                raise UnitError("division by zero")
            except OverflowError:
                raise UnitError("result too large")
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in funcs and not n.keywords and 1 <= len(n.args) <= 4:
            return funcs[n.func.id](*[ev(a) for a in n.args])
        raise UnitError("unsupported expression")

    if len(expr) > 200:
        raise UnitError("expression too long")
    try:
        r = ev(ast.parse(expr.strip(), mode="eval"))
    except SyntaxError:
        raise UnitError("syntax error")
    except RecursionError:
        raise UnitError("expression too deep")
    return r


# ----------------------------------------------------------------------------------------------------------------
# Bus / Kernel
# ----------------------------------------------------------------------------------------------------------------
class Result(NamedTuple):
    ok: bool
    out: str
    verb: str
    step: str


class Verb(NamedTuple):
    fn: Callable[["Unit", list[str]], str]
    lo: int       # minimum args
    hi: int       # maximum args; the last one takes the rest of the line
    usage: str
    meta: bool    # meta verbs (snapshot/restore/skill def/del) are not allowed inside a skill


class Bus:
    """Routes verbs to handlers and fires add-on hooks. Add-ons implement any of before_step/after_step/on_error."""

    def __init__(self) -> None:
        self.verbs: dict[str, Verb] = {}
        self.addons: list[Any] = []

    def register(self, name: str, fn: Callable, lo: int, hi: int, usage: str, meta: bool = False) -> None:
        self.verbs[name.upper()] = Verb(fn, lo, hi, usage, meta)

    def fire(self, hook: str, *args: Any) -> None:
        for a in self.addons:
            f = getattr(a, hook, None)
            if f:
                try:
                    f(*args)
                except Exception:
                    pass  # an add-on can observe, never break the core


class Unit:
    def __init__(self, home: str | os.PathLike | None = None, clock: Callable[[], float] = time.time):
        self.home = Path(home or os.environ.get("UNIT_HOME") or ".unit")
        self.home.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self.store = Store(self.home)
        self.keys = Keyring(self.home)
        self.files = FileConnector(self.home)
        self.bus = Bus()
        self.stats = {"steps": 0, "errors": 0}
        self._depth = 0
        _register_verbs(self.bus)

    # -- add-ons -----------------------------------------------------------------------------------------------
    def add_addon(self, addon: Any) -> None:
        self.bus.addons.append(addon)

    # -- kernel ------------------------------------------------------------------------------------------------
    def parse(self, step: str) -> tuple[str, list[str]]:
        step = step.strip()
        if not step:
            raise UnitError("empty command")
        if len(step) > MAX_LINE:
            raise UnitError("line too long")
        if any(ord(c) < 32 and c != "\t" for c in step):
            raise UnitError("control characters not allowed")
        parts = step.split(None, 1)
        verb = parts[0].upper()
        spec = self.bus.verbs.get(verb)
        if spec is None:
            raise UnitError(f"unknown verb {verb}; try HELP")
        rest = parts[1] if len(parts) > 1 else ""
        args = rest.split(None, spec.hi - 1) if spec.hi > 0 and rest else []
        if len(args) < spec.lo or (spec.hi == 0 and rest):
            raise UnitError(f"usage: {spec.usage}")
        return verb, args

    def step(self, step: str) -> Result:
        self.stats["steps"] += 1
        self.bus.fire("before_step", step)
        verb = step.split(None, 1)[0].upper() if step.split() else ""
        try:
            verb, args = self.parse(step)
            res = Result(True, self.bus.verbs[verb].fn(self, args), verb, step)
        except UnitError as e:
            self.stats["errors"] += 1
            self.bus.fire("on_error", step, e)
            res = Result(False, f"ERR {e}", verb, step)
        self.bus.fire("after_step", step, res)
        return res

    @staticmethod
    def split_chain(line: str) -> list[str]:
        if re.match(r"\s*skill\s+def\b", line, re.I):
            return [line]  # a definition uses ';' between steps and may contain the word 'then'
        return [s for s in re.split(r"\s+then\s+", line.strip(), flags=re.I)]

    def exec(self, line: str) -> list[Result]:
        """Run a line; steps are chained with ' then ' and stop at the first error."""
        results: list[Result] = []
        for s in self.split_chain(line):
            r = self.step(s)
            results.append(r)
            if not r.ok:
                break
        return results

    def run(self, line: str) -> str:
        """Like exec, but returns the joined output and raises UnitError on failure."""
        rs = self.exec(line)
        if not rs[-1].ok:
            raise UnitError(rs[-1].out[4:])
        return "\n".join(r.out for r in rs)


# ----------------------------------------------------------------------------------------------------------------
# verbs
# ----------------------------------------------------------------------------------------------------------------
def _register_verbs(bus: Bus) -> None:
    R = bus.register

    def ping(u, a): return "PONG"

    def echo(u, a): return a[0] if a else ""

    def set_(u, a):
        u.store.append("set", a[0], a[1])
        return "OK"

    def get(u, a):
        if a[0] not in u.store.kv:
            raise UnitError("no such key")
        return u.store.kv[a[0]]

    def del_(u, a):
        u.store.append("del", a[0])
        return "OK"

    def incr(u, a):
        try:
            by = int(a[1]) if len(a) > 1 else 1
            cur = int(u.store.kv.get(a[0], "0"))
        except ValueError:
            raise UnitError("not an integer")
        if abs(by) > 10**12 or abs(cur + by) > 10**15:
            raise UnitError("integer out of range")
        u.store.append("set", a[0], str(cur + by))
        return str(cur + by)

    def list_(u, a):
        pre = a[0] if a else ""
        rows = [f"{k}={v}" for k, v in sorted(u.store.kv.items()) if k.startswith(pre)]
        return "\n".join(rows) if rows else "(empty)"

    def calc_(u, a):
        r = calc(a[0])
        return str(round(r, 12)) if isinstance(r, float) else str(r)

    def read(u, a): return u.files.read(a[0])

    def write(u, a):
        return f"OK {u.files.write(a[0], a[1] if len(a) > 1 else '')} bytes"

    def files(u, a):
        n = u.files.names()
        return "\n".join(n) if n else "(none)"

    def clock(u, a):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(u.clock()))

    def skill(u, a):
        sub, rest = a[0].upper(), (a[1] if len(a) > 1 else "")
        if sub == "LIST":
            return "\n".join(sorted(u.store.skills)) or "(none)"
        if sub == "SHOW":
            if rest not in u.store.skills:
                raise UnitError("no such skill")
            return "; ".join(u.store.skills[rest])
        if sub == "DEF":
            if u._depth:
                raise UnitError("SKILL DEF is not allowed inside a skill")
            m = re.fullmatch(r"([A-Za-z0-9_.-]{1,32})\s*=\s*(.+)", rest)
            if not m:
                raise UnitError("usage: SKILL DEF name = step; step; ...")
            steps = [s.strip() for s in m.group(2).split(";") if s.strip()]
            if not 1 <= len(steps) <= MAX_STEPS:
                raise UnitError(f"a skill has 1-{MAX_STEPS} steps")
            for s in steps:
                v = s.split(None, 1)[0].upper()
                if v not in u.bus.verbs:
                    raise UnitError(f"unknown verb {v} in skill")
                if u.bus.verbs[v].meta:
                    raise UnitError(f"{v} is not allowed inside a skill")
                if v == "SKILL" and re.match(r"skill\s+(def|del)\b", s, re.I):
                    raise UnitError("SKILL DEF/DEL is not allowed inside a skill")
            u.store.append("skill", m.group(1), steps)
            return "OK"
        if sub == "DEL":
            if u._depth:
                raise UnitError("SKILL DEL is not allowed inside a skill")
            u.store.append("unskill", rest)
            return "OK"
        if sub == "RUN":
            m = re.fullmatch(r"([A-Za-z0-9_.-]{1,32})(?:\s+(.*))?", rest)
            if not m or m.group(1) not in u.store.skills:
                raise UnitError("no such skill")
            if u._depth >= MAX_DEPTH:
                raise UnitError("skill nesting too deep")
            args = (m.group(2) or "").split()
            outs = []
            u._depth += 1
            try:
                for s in u.store.skills[m.group(1)]:
                    s = re.sub(r"\$(\d|\*)", lambda mm: " ".join(args) if mm.group(1) == "*" else (args[int(mm.group(1)) - 1] if 0 < int(mm.group(1)) <= len(args) else ""), s)
                    r = u.step(s)
                    if not r.ok:
                        raise UnitError(f"skill {m.group(1)} failed at '{s}': {r.out[4:]}")
                    outs.append(r.out)
            finally:
                u._depth -= 1
            return "\n".join(outs)
        raise UnitError("usage: SKILL LIST | SHOW n | DEF n = s; s | DEL n | RUN n args")

    def hash_(u, a): return source_sha256()

    def chain(u, a):
        head = verify_chain(u.store.entries)
        return f"chain ok entries={len(u.store.entries)} head={head[:16]}"

    def log(u, a):
        try:
            n = int(a[0]) if a else 10
        except ValueError:
            raise UnitError("usage: LOG [n]")
        rows = [f"{e['seq']:>4} {e['op']:<7} {' '.join(map(str, e['a']))[:60]}  {e['hash'][:8]}" for e in (u.store.entries[-n:] if n > 0 else [])]
        return "\n".join(rows) if rows else "(empty)"

    def pubkey(u, a): return u.keys.public.hex()

    def status(u, a):
        return "\n".join([
            f"unit: {__version__}", f"source: sha256:{source_sha256()[:16]}", f"keys: {len(u.store.kv)}",
            f"skills: {len(u.store.skills)}", f"journal: {len(u.store.entries)} head={u.store.head[:16]}",
            f"state: {u.store.digest()[:16]}", f"signer: ed25519:{pub_id(u.keys.public)}",
            f"session: steps={u.stats['steps']} errors={u.stats['errors']}"])

    def snapshot(u, a):
        scheme = (a[1] if len(a) > 1 else "ed25519").lower()
        doc = make_snapshot(u.store, u.keys, scheme)
        data = json.dumps(doc, indent=1, sort_keys=True).encode()
        atomic_write(Path(a[0]), data, 0o644, exclusive=True)
        return f"snapshot {a[0]} scheme={scheme} entries={doc['body']['entries']} head={doc['body']['head'][:16]} bytes={len(data)}"

    def load_doc(path: str) -> Any:
        try:
            return json.loads(Path(path).read_text())
        except (OSError, ValueError) as e:
            raise UnitError(f"cannot read snapshot: {type(e).__name__}")

    def opts(a):
        pk, flags = None, set()
        for t in a[1:]:
            if t.lower().startswith("pubkey="):
                pk = t[7:]
            else:
                flags.add(t.lower())
        return pk, flags

    def verify(u, a):
        pk, flags = opts(a)
        s = verify_snapshot(load_doc(a[0]), u.keys, pk, "unpinned" in flags)
        return (f"OK scheme={s['scheme']} signer={s['signer']} entries={s['entries']} head={s['head'][:16]} "
                f"build={'same' if s['same_build'] else 'different'} pinned={'no' if 'unpinned' in flags and not pk else 'yes'}")

    def restore(u, a):
        pk, flags = opts(a)
        s = verify_snapshot(load_doc(a[0]), u.keys, pk)
        if u.store.entries and "force" not in flags:
            raise UnitError("this unit already has state; add 'force' to replace it (the old journal is kept aside)")
        u.store.replace_with(s["journal"])
        return f"restored entries={s['entries']} head={s['head'][:16]} build={'same' if s['same_build'] else 'different'}"

    def clone(u, a):
        data = source_bytes()
        atomic_write(Path(a[0]), data, 0o755, exclusive=True)
        if sha256_hex(Path(a[0]).read_bytes()) != sha256_hex(data):
            raise UnitError("clone verification failed")
        return f"cloned {a[0]} bytes={len(data)} sha256={sha256_hex(data)[:16]}"

    def help_(u, a):
        return "\n".join(f"{v.usage}" for _, v in sorted(u.bus.verbs.items()))

    R("PING", ping, 0, 0, "PING")
    R("ECHO", echo, 0, 1, "ECHO [text]")
    R("SET", set_, 2, 2, "SET key value")
    R("GET", get, 1, 1, "GET key")
    R("DEL", del_, 1, 1, "DEL key")
    R("INCR", incr, 1, 2, "INCR key [n]")
    R("LIST", list_, 0, 1, "LIST [prefix]")
    R("CALC", calc_, 1, 1, "CALC expression   (+ - * / // % **, abs min max round)")
    R("READ", read, 1, 1, "READ file          (sandboxed to <home>/files)")
    R("WRITE", write, 1, 2, "WRITE file [text]")
    R("FILES", files, 0, 0, "FILES")
    R("CLOCK", clock, 0, 0, "CLOCK")
    R("SKILL", skill, 1, 2, "SKILL LIST | SHOW n | DEF n = step; step | DEL n | RUN n args   ($1..$9, $*)", meta=False)
    R("HASH", hash_, 0, 0, "HASH              (sha256 of this very file)")
    R("CHAIN", chain, 0, 0, "CHAIN             (verify the journal hash chain)")
    R("LOG", log, 0, 1, "LOG [n]")
    R("PUBKEY", pubkey, 0, 0, "PUBKEY            (this unit's Ed25519 public key)")
    R("STATUS", status, 0, 0, "STATUS")
    R("SNAPSHOT", snapshot, 1, 2, "SNAPSHOT path [ed25519|hmac]", meta=True)
    R("VERIFY", verify, 1, 4, "VERIFY path [pubkey=HEX] [unpinned]", meta=True)
    R("RESTORE", restore, 1, 4, "RESTORE path [pubkey=HEX] [force]", meta=True)
    R("CLONE", clone, 1, 1, "CLONE path       (copy this file, byte-identical)", meta=True)
    R("HELP", help_, 0, 0, "HELP")


# ----------------------------------------------------------------------------------------------------------------
# self-test and demo: numbered checks
# ----------------------------------------------------------------------------------------------------------------
class Checks:
    def __init__(self, title: str, out: Callable[[str], None] = print):
        self.title, self.out, self.n, self.failed = title, out, 0, []

    def __call__(self, name: str, cond: Any) -> bool:
        self.n += 1
        ok = bool(cond)
        if not ok:
            self.failed.append(f"{self.n:02d} {name}")
        self.out(f"[{self.n:02d}] {'PASS' if ok else 'FAIL'}  {name}")
        return ok

    def expect_error(self, name: str, fn: Callable[[], Any], contains: str = "") -> bool:
        try:
            fn()
        except UnitError as e:
            return self(name, contains in str(e))
        except Exception as e:  # any other exception is a failure of the unit's error discipline
            return self(f"{name} (raised {type(e).__name__})", False)
        return self(name, False)

    def finish(self) -> bool:
        ok = not self.failed
        self.out(f"{self.title}: {self.n - len(self.failed)}/{self.n} checks passed" + ("" if ok else "  FAILED: " + ", ".join(self.failed)))
        return ok


def selftest(out: Callable[[str], None] = print) -> bool:
    c = Checks("selftest", out)
    c("sha256 known answer", sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    t1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    c("ed25519 RFC 8032 test 1: public key", ed25519_public(t1).hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    s1 = ed25519_sign(t1, b"")
    c("ed25519 RFC 8032 test 1: signature", s1.hex() == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    t2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    c("ed25519 RFC 8032 test 2: signature", ed25519_sign(t2, b"\x72").hex() == "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    pub1 = ed25519_public(t1)
    c("ed25519 verify accepts, rejects altered message", ed25519_verify(pub1, b"", s1) and not ed25519_verify(pub1, b"x", s1))
    c("ed25519 rejects flipped signature bit and S >= L", not ed25519_verify(pub1, b"", s1[:-1] + bytes([s1[-1] ^ 1])) and not ed25519_verify(pub1, b"", s1[:32] + _Q.to_bytes(32, "little")))
    c("hmac-sha256 RFC 4231 test 2", hmac_sign(b"Jefe", b"what do ya want for nothing?").hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    c("source imports are standard library only", imported_modules(source_bytes().decode()) <= set(sys.stdlib_module_names))
    c("source hash is stable and 64 hex chars", source_sha256() == source_sha256() and re.fullmatch(r"[0-9a-f]{64}", source_sha256()))
    with tempfile.TemporaryDirectory(prefix="unit-selftest-") as d:
        u = Unit(Path(d) / "h")
        c("set/get round-trip", u.run("set k hello world") == "OK" and u.run("get k") == "hello world")
        c("then-chaining runs steps in order", u.run("incr n 5 then incr n 2 then get n").endswith("7"))
        c("journal chain verifies", u.run("chain").startswith("chain ok entries=3"))
        u2 = Unit(Path(d) / "h")
        c("state survives reopen", u2.run("get k") == "hello world" and u2.store.head == u.store.head)
        c("safe calculator", u.run("calc 2*(3+4)**2") == "98")
        c.expect_error("calculator refuses code", lambda: u.run("calc __import__('os')"), "unsupported")
        snap = Path(d) / "s.json"
        u.run(f"snapshot {snap}")
        c("signed snapshot verifies (pinned)", u.run(f"verify {snap}").startswith("OK"))
        doc = json.loads(snap.read_text())
        doc["body"]["journal"][0]["a"][1] = "evil"
        bad = Path(d) / "bad.json"
        bad.write_text(json.dumps(doc))
        c.expect_error("tampered snapshot is refused", lambda: u.run(f"verify {bad}"))
        cl = Path(d) / "unit_copy.py"
        u.run(f"clone {cl}")
        c("clone is byte-identical", sha256_hex(cl.read_bytes()) == source_sha256())
    return c.finish()


def demo(out: Callable[[str], None] = print) -> bool:
    c = Checks("demo", out)
    out(f"System on a Unit {__version__}  source sha256:{source_sha256()[:16]}  ({len(source_bytes())} bytes)")
    with tempfile.TemporaryDirectory(prefix="unit-demo-") as d:
        d = Path(d)
        clk = iter(range(1_800_000_000, 1_800_001_000, 7))
        u = Unit(d / "a", clock=lambda: next(clk))
        log: list[str] = []

        class Spy:
            def before_step(self, s): log.append("b")
            def after_step(self, s, r): log.append("a")
            def on_error(self, s, e): log.append("e")

        u.add_addon(Spy())
        out("-- boot: the four parts of the unit")
        c("kernel answers PING", u.run("ping") == "PONG")
        c("status names version and own source hash", f"sha256:{source_sha256()[:16]}" in u.run("status"))
        c("key file is private (mode 0600) and never printed", oct((d / "a" / "unit.key").stat().st_mode & 0o777) == "0o600" and "ed25519_seed" not in u.run("status") + u.run("pubkey"))
        c("hash verb equals sha256 of the file", u.run("hash") == source_sha256())
        out("-- memory (hash-chained journal)")
        c("SET stores a value with spaces", u.run("set greeting hello from the unit") == "OK" and u.run("get greeting") == "hello from the unit")
        c("INCR counts", u.run("incr visits") == "1" and u.run("incr visits 41") == "42")
        c("LIST by prefix", u.run("set cfg/mode fast then set cfg/level 3 then list cfg/") == "OK\nOK\ncfg/level=3\ncfg/mode=fast")
        c("DEL removes", u.run("del cfg/mode") == "OK" and "no such key" in u.exec("get cfg/mode")[0].out)
        c("bad key refused", "bad key" in u.exec("set bad;key 1")[0].out)
        c("control chars refused", not u.exec("set a b\x01c")[0].ok)
        c("oversized value refused", not u.exec("set big " + "x" * 2000)[0].ok)
        c("chain verifies", u.run("chain").startswith("chain ok"))
        head1 = u.store.head
        out("-- skills (named procedures stored in memory)")
        c("define a skill", u.run("skill def bump = incr $1 $2; get $1") == "OK")
        c("run a skill with arguments", u.run("skill run bump hits 5") == "5\n5")
        c("skill args fill positionally ($1 key, $2 amount)", u.run("skill run bump hits 2") == "7\n7")
        c("skills can call skills", u.run("skill def twice = skill run bump $1 1; skill run bump $1 1") == "OK" and u.run("skill run twice hits").splitlines()[-1] == "9")
        c("recursive skill stops at depth limit", u.run("skill def loop = skill run loop") == "OK" and "too deep" in u.exec("skill run loop")[0].out)
        c("meta verbs are blocked inside skills", "not allowed" in u.exec("skill def evil = snapshot /tmp/x")[0].out)
        c("unknown verb in a skill is refused at definition", "unknown verb" in u.exec("skill def x = frobnicate")[0].out)
        c("skill list/show", u.run("skill list").split() == ["bump", "loop", "twice"] and u.run("skill show bump") == "incr $1 $2; get $1")
        out("-- bus: add-on hooks")
        c("add-on saw before/after for every step and on_error for failures", log.count("b") == log.count("a") and log.count("e") >= 5)
        out("-- connectors (I/O)")
        c("echo connector", u.run("echo hi there") == "hi there")
        c("file connector write/read", u.run("write notes/a.txt hello file") == "OK 10 bytes" and u.run("read notes/a.txt") == "hello file")
        c("file connector lists", u.run("files") == "notes/a.txt")
        c("path traversal refused", all(not u.exec(x)[0].ok for x in ("read ../unit.key", "read /etc/passwd", "write ../x hi", "read notes/../../unit.key")))
        c("symlink escape refused", _symlink_escape_refused(u, d))
        c("clock connector uses the injected clock", u.run("clock") == "2027-01-15T08:00:00Z")
        c("calc is evaluated safely", u.run("calc 10/4 then calc (7+3)*2**5") == "2.5\n320")
        c("calc refuses code and huge powers", all(not u.exec(x)[0].ok for x in ("calc open('x')", "calc 9**9**9", "calc 1/0", "calc ().__class__")))
        out("-- signed snapshots")
        s_ed, s_hm = d / "ed.snap", d / "hm.snap"
        c("snapshot (ed25519)", u.run(f"snapshot {s_ed}").startswith("snapshot"))
        c("snapshot (hmac-sha256)", u.run(f"snapshot {s_hm} hmac").startswith("snapshot"))
        c("both verify against this unit's keys", u.run(f"verify {s_ed}").startswith("OK scheme=ed25519") and u.run(f"verify {s_hm}").startswith("OK scheme=hmac"))
        c("snapshot refuses to overwrite", "already exists" in u.exec(f"snapshot {s_ed}")[0].out)
        c("snapshot records this build", "build=same" in u.run(f"verify {s_ed}"))
        doc = json.loads(s_ed.read_text())

        def variant(mut) -> Path:
            x = json.loads(json.dumps(doc))
            mut(x)
            p = d / f"v{len(list(d.glob('v*.snap')))}.snap"
            p.write_text(json.dumps(x))
            return p

        def drop(x): x["body"]["journal"].pop()
        def edit(x): x["body"]["journal"][0]["a"][1] = "evil"
        def reorder(x): x["body"]["journal"][1], x["body"]["journal"][2] = x["body"]["journal"][2], x["body"]["journal"][1]
        def resig(x): x["sig"] = "00" * 64
        def head(x): x["body"]["head"] = "0" * 64
        def sdig(x): x["body"]["state_digest"] = "0" * 64
        for name, m in (("dropped entry", drop), ("edited value", edit), ("reordered entries", reorder), ("forged signature", resig), ("forged head", head), ("forged state digest", sdig)):
            p = variant(m)
            c(f"tamper refused: {name}", not u.exec(f"verify {p}")[0].ok)
        # an attacker who re-chains hashes after editing still cannot re-sign
        def rechain(x):
            prev = GENESIS
            x["body"]["journal"][0]["a"][1] = "evil"
            for e in x["body"]["journal"]:
                e["hash"] = entry_hash(prev, e)
                prev = e["hash"]
            x["body"]["head"] = prev
        c("tamper refused: edit + re-chain hashes (signature no longer matches)", not u.exec(f"verify {variant(rechain)}")[0].ok)
        c("garbage file refused", not u.exec(f"verify {variant(lambda x: x.clear())}")[0].ok and not u.exec(f"verify {d / 'nonexistent'}")[0].ok)
        out("-- restore into a fresh unit")
        b = Unit(d / "b")
        pub = u.run("pubkey")
        c("a different unit does not trust the snapshot by default", not b.exec(f"restore {s_ed}")[0].ok)
        c("restore with the pinned public key", b.exec(f"restore {s_ed} pubkey={pub}")[0].ok and b.run("get greeting") == "hello from the unit")
        c("restored state, journal head and digest match", b.store.head == u.store.head and b.store.digest() == u.store.digest())
        c("restore into a unit that has state needs 'force'", "force" in b.exec(f"restore {s_ed} pubkey={pub}")[0].out)
        c("wrong pinned key refused", not Unit(d / "c").exec(f"restore {s_ed} pubkey={'11' * 32}")[0].ok)
        c("unpinned verify checks the signature only", Unit(d / "e").run(f"verify {s_ed} unpinned").endswith("pinned=no"))
        c("restored unit keeps going on the same chain", b.run("incr visits") == "43" and b.store.entries[-1]["seq"] == len(u.store.entries) + 1)
        c("old history is verifiable via the shared prefix", b.store.entries[:len(u.store.entries)] == u.store.entries)
        out("-- journal protection")
        raw = (d / "a" / "journal.jsonl").read_bytes()
        (d / "t").mkdir()
        (d / "t" / "journal.jsonl").write_bytes(raw.replace(b"hello from the unit", b"hello from the evil"))
        c.expect_error("edited journal on disk refuses to open", lambda: Unit(d / "t"), "chain broken")
        (d / "t" / "journal.jsonl").write_bytes(raw[:-10])
        c.expect_error("truncated journal refuses to open", lambda: Unit(d / "t"))
        stale = Unit(d / "a")
        Unit(d / "a").run("set race 1")
        c("a stale writer cannot fork the chain", not stale.exec("set race 2")[0].ok)
        out("-- the unit copies itself")
        cp = d / "copy" / "unit.py"
        c("clone verb writes a byte-identical copy", u.run(f"clone {cp}").startswith("cloned") and sha256_hex(cp.read_bytes()) == source_sha256())
        c("clone refuses to overwrite", not u.exec(f"clone {cp}")[0].ok)
        import subprocess
        r = subprocess.run([sys.executable, "-I", str(cp), "selftest"], capture_output=True, text=True, timeout=120)
        c("the clone runs its own selftest in isolated mode (python -I)", r.returncode == 0 and "checks passed" in r.stdout)
        r = subprocess.run([sys.executable, "-I", str(cp), "--home", str(d / "a"), "get", "greeting"], capture_output=True, text=True, timeout=60)
        c("the clone opens the original's state and reads it", r.stdout.strip() == "hello from the unit")
        c("snapshot head is the hash of its last journal entry", doc["body"]["head"] == doc["body"]["journal"][-1]["hash"] and head1 != doc["body"]["head"])
        c("selftest passes inside the demo", selftest(lambda s: None))
    return c.finish()


def _symlink_escape_refused(u: Unit, d: Path) -> bool:
    try:
        link = u.files.root / "link"
        os.symlink(d, link)
    except OSError:
        return True
    try:
        return not u.exec("read link/a/unit.key")[0].ok
    finally:
        link.unlink()


# ----------------------------------------------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------------------------------------------
USAGE = """System on a Unit %s -- one file, standard library only.
  python unit.py [--home DIR] <command line>     e.g.  set a 1   |   incr n then get n   |   calc "2*(3+4)"
  python unit.py selftest                        built-in checks (crypto vectors, store, snapshots, tamper)
  python unit.py demo                            end-to-end demo with numbered checks
  python unit.py shell                           read command lines from stdin
  python unit.py version | help
Home is --home, $UNIT_HOME, or ./.unit. Verbs: ping echo set get del incr list calc read write files clock skill
hash chain log pubkey status snapshot verify restore clone help.""" % __version__


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    home = None
    if args[:1] == ["--home"]:
        if len(args) < 2:
            print("usage: --home DIR", file=sys.stderr)
            return 2
        home, args = args[1], args[2:]
    if not args or args[0] in ("-h", "--help"):
        print(USAGE)
        return 0 if args else 2
    cmd = args[0].lower()
    if cmd == "version":
        print(f"unit {__version__} sha256:{source_sha256()}")
        return 0
    if cmd == "selftest":
        return 0 if selftest() else 1
    if cmd == "demo":
        return 0 if demo() else 1
    try:
        u = Unit(home)
    except UnitError as e:
        print(f"ERR {e}", file=sys.stderr)
        return 1
    if cmd == "shell":
        code = 0
        for line in sys.stdin:
            if line.strip():
                for r in u.exec(line):
                    print(r.out)
                    code = 0 if r.ok else 1
        return code
    rs = u.exec(" ".join(args))
    for r in rs:
        print(r.out, file=sys.stdout if r.ok else sys.stderr)
    return 0 if rs[-1].ok else 1


if __name__ == "__main__":
    sys.exit(main())
