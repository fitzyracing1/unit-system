"""Tests for unit.py. Run: python -m pytest -q   (the unit itself needs nothing but the standard library)."""
import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import unit  # noqa: E402
from unit import Unit, UnitError  # noqa: E402

UNIT_PY = ROOT / "unit.py"


@pytest.fixture
def u(tmp_path):
    return Unit(tmp_path / "home")


def cli(*args, home=None, input=None, isolated=True):
    cmd = [sys.executable] + (["-I"] if isolated else []) + [str(UNIT_PY)]
    if home:
        cmd += ["--home", str(home)]
    return subprocess.run(cmd + list(args), capture_output=True, text=True, input=input, timeout=120)


# ---------------------------------------------------------------- the one-file rule
def test_single_file_system():
    assert UNIT_PY.is_file()
    assert unit.__version__ == "0.1.0"


def test_only_stdlib_imports():
    src = UNIT_PY.read_text()
    assert unit.imported_modules(src) <= set(sys.stdlib_module_names)


def test_no_function_level_third_party_imports():
    names = {n.names[0].name.split(".")[0] for n in ast.walk(ast.parse(UNIT_PY.read_text())) if isinstance(n, ast.Import)}
    assert not names & {"cryptography", "nacl", "numpy", "requests", "pytest", "yaml"}


def test_runs_isolated_from_another_directory(tmp_path):
    other = tmp_path / "copy.py"
    other.write_bytes(UNIT_PY.read_bytes())
    r = subprocess.run([sys.executable, "-I", str(other), "selftest"], capture_output=True, text=True, cwd=str(tmp_path), timeout=120)
    assert r.returncode == 0 and "checks passed" in r.stdout


def test_imports_nothing_extra_at_runtime():
    code = "import sys, unit; extra=[m for m in sys.modules if m.split('.')[0] in ('cryptography','numpy','nacl')]; print(extra)"
    r = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, %r); %s" % (str(ROOT), code)], capture_output=True, text=True)
    assert r.stdout.strip() == "[]"


# ---------------------------------------------------------------- crypto
VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "72", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
]


@pytest.mark.parametrize("seed,msg,pub,sig", VECTORS)
def test_ed25519_rfc8032_vectors(seed, msg, pub, sig):
    seed, msg = bytes.fromhex(seed), bytes.fromhex(msg)
    assert unit.ed25519_public(seed).hex() == pub
    assert unit.ed25519_sign(seed, msg).hex() == sig
    assert unit.ed25519_verify(bytes.fromhex(pub), msg, bytes.fromhex(sig))


def test_ed25519_roundtrip_random():
    seed = os.urandom(32)
    pub = unit.ed25519_public(seed)
    for msg in (b"", b"a", os.urandom(1000)):
        assert unit.ed25519_verify(pub, msg, unit.ed25519_sign(seed, msg))


def test_ed25519_rejects_wrong_message_key_and_mutated_sig():
    seed, other = os.urandom(32), os.urandom(32)
    pub = unit.ed25519_public(seed)
    sig = unit.ed25519_sign(seed, b"m")
    assert not unit.ed25519_verify(pub, b"n", sig)
    assert not unit.ed25519_verify(unit.ed25519_public(other), b"m", sig)
    for i in (0, 31, 32, 63):
        bad = bytearray(sig)
        bad[i] ^= 1
        assert not unit.ed25519_verify(pub, b"m", bytes(bad))


@pytest.mark.parametrize("pub,sig", [(b"", b""), (b"\x00" * 32, b"\x00" * 64), (b"\xff" * 32, b"\xff" * 64), (b"\x01" * 31, b"\x01" * 64)])
def test_ed25519_garbage_never_raises(pub, sig):
    assert unit.ed25519_verify(pub, b"m", sig) is False


def test_ed25519_rejects_s_not_reduced():
    seed = os.urandom(32)
    pub = unit.ed25519_public(seed)
    sig = unit.ed25519_sign(seed, b"m")
    s = int.from_bytes(sig[32:], "little") + unit._Q
    assert s < 2**256
    assert not unit.ed25519_verify(pub, b"m", sig[:32] + s.to_bytes(32, "little"))


def test_ed25519_seed_length_checked():
    with pytest.raises(ValueError):
        unit.ed25519_public(b"short")


def test_hmac_rfc4231():
    assert unit.hmac_sign(b"Jefe", b"what do ya want for nothing?").hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


def test_canonical_is_order_independent():
    assert unit.canonical({"b": 1, "a": [1, 2]}) == unit.canonical({"a": [1, 2], "b": 1}) == b'{"a":[1,2],"b":1}'


# ---------------------------------------------------------------- kernel and memory
def test_ping_echo(u):
    assert u.run("ping") == "PONG"
    assert u.run("echo hello  world") == "hello  world"
    assert u.run("echo") == ""


def test_verbs_are_case_insensitive(u):
    assert u.run("SeT a 1") == "OK" and u.run("GET a") == "1"


def test_set_get_values_with_spaces(u):
    u.run("set k a b   c")
    assert u.run("get k") == "a b   c"


def test_get_missing(u):
    r = u.exec("get nope")[0]
    assert not r.ok and r.out == "ERR no such key"


def test_del(u):
    u.run("set a 1")
    assert u.run("del a") == "OK"
    assert not u.exec("del a")[0].ok


def test_overwrite_key(u):
    u.run("set a 1 then set a 2")
    assert u.run("get a") == "2" and len(u.store.entries) == 2


def test_incr(u):
    assert u.run("incr n") == "1"
    assert u.run("incr n 10") == "11"
    assert u.run("incr n -20") == "-9"


def test_incr_rejects_non_integer(u):
    u.run("set n abc")
    assert not u.exec("incr n")[0].ok
    assert not u.exec("incr m xyz")[0].ok
    assert not u.exec("incr m 99999999999999999")[0].ok


def test_list_prefix_sorted(u):
    u.run("set b/2 y then set b/1 x then set a 0")
    assert u.run("list b/") == "b/1=x\nb/2=y"
    assert u.run("list").splitlines() == ["a=0", "b/1=x", "b/2=y"]
    assert u.run("list zzz") == "(empty)"


@pytest.mark.parametrize("key", ["", "a b", "a;b", "x" * 65, "ключ", "a\\b", "a?b", "a*"])
def test_bad_keys(u, key):
    r = u.exec(f"set {key} v" if key and " " not in key else "set")[0]
    assert not r.ok


@pytest.mark.parametrize("key", ["a", "A.b-c_d:e/f", "x" * 64, "0"])
def test_good_keys(u, key):
    assert u.run(f"set {key} v") == "OK"


def test_value_limits(u):
    assert u.exec("set k " + "x" * unit.MAX_VALUE)[0].ok
    assert not u.exec("set k " + "x" * (unit.MAX_VALUE + 1))[0].ok


def test_control_chars_rejected(u):
    assert not u.exec("set k a\x00b")[0].ok
    assert not u.exec("set k a\x1bb")[0].ok


def test_line_length_limit(u):
    assert not u.exec("echo " + "x" * 5000)[0].ok


def test_unknown_verb_and_usage(u):
    assert "unknown verb" in u.exec("frob")[0].out
    assert "usage" in u.exec("set onlykey")[0].out
    assert "usage" in u.exec("ping extra")[0].out
    assert not u.exec("")[0].ok and not u.exec("   ")[0].ok


def test_then_chain_stops_at_first_error(u):
    rs = u.exec("set a 1 then get nope then set b 2")
    assert [r.ok for r in rs] == [True, False]
    assert "b" not in u.store.kv


def test_run_raises_unit_error(u):
    with pytest.raises(UnitError, match="no such key"):
        u.run("get nope")


def test_memory_capacity(u, monkeypatch):
    monkeypatch.setattr(unit, "MAX_KEYS", 3)
    u.run("set a 1 then set b 2 then set c 3")
    assert "memory full" in u.exec("set d 4")[0].out
    assert u.exec("set a 9")[0].ok  # overwrite is fine
    assert len(u.store.entries) == 4  # the refused write left no journal entry


def test_failed_command_does_not_touch_journal(u):
    u.run("set a 1")
    n = len(u.store.entries)
    for bad in ("del zzz", "set bad;key 1", "incr a x"):
        u.exec(bad)
    assert len(u.store.entries) == n and u.store.kv == {"a": "1"}


# ---------------------------------------------------------------- journal chain
def test_state_persists_across_open(tmp_path):
    a = Unit(tmp_path / "h")
    a.run("set a 1 then set b 2 then skill def s = get a")
    b = Unit(tmp_path / "h")
    assert b.store.kv == {"a": "1", "b": "2"} and b.store.skills == {"s": ["get a"]} and b.store.head == a.store.head


def test_chain_verify_output(u):
    u.run("set a 1")
    assert u.run("chain").startswith("chain ok entries=1 head=")


def test_log_output(u):
    u.run("set a 1 then set b 2")
    assert len(u.run("log").splitlines()) == 2 and len(u.run("log 1").splitlines()) == 1
    assert u.run("log 0") == "(empty)"


def test_edited_journal_refused(tmp_path):
    a = Unit(tmp_path / "h")
    a.run("set a 1 then set b 2")
    p = tmp_path / "h" / "journal.jsonl"
    p.write_bytes(p.read_bytes().replace(b'"1"', b'"9"'))
    with pytest.raises(UnitError, match="chain broken"):
        Unit(tmp_path / "h")


def test_reordered_journal_refused(tmp_path):
    a = Unit(tmp_path / "h")
    a.run("set a 1 then set b 2")
    p = tmp_path / "h" / "journal.jsonl"
    l1, l2, _ = p.read_bytes().split(b"\n")
    p.write_bytes(l2 + b"\n" + l1 + b"\n")
    with pytest.raises(UnitError):
        Unit(tmp_path / "h")


def test_truncated_journal_line_refused(tmp_path):
    a = Unit(tmp_path / "h")
    a.run("set a 1 then set b 2")
    p = tmp_path / "h" / "journal.jsonl"
    p.write_bytes(p.read_bytes()[:-8])
    with pytest.raises(UnitError):
        Unit(tmp_path / "h")


def test_rechained_but_invalid_op_refused(tmp_path):
    entry = {"seq": 1, "op": "set", "a": ["bad key", "v"]}
    entry["hash"] = unit.entry_hash(unit.GENESIS, entry)
    (tmp_path / "h").mkdir()
    (tmp_path / "h" / "journal.jsonl").write_bytes(unit.canonical(entry) + b"\n")
    with pytest.raises(UnitError, match="bad key"):
        Unit(tmp_path / "h")


def test_unknown_journal_op_refused(tmp_path):
    entry = {"seq": 1, "op": "format_disk", "a": []}
    entry["hash"] = unit.entry_hash(unit.GENESIS, entry)
    (tmp_path / "h").mkdir()
    (tmp_path / "h" / "journal.jsonl").write_bytes(unit.canonical(entry) + b"\n")
    with pytest.raises(UnitError, match="unknown journal op"):
        Unit(tmp_path / "h")


def test_stale_writer_cannot_fork(tmp_path):
    a, b = Unit(tmp_path / "h"), Unit(tmp_path / "h")
    a.run("set x 1")
    assert "changed on disk" in b.exec("set x 2")[0].out
    assert Unit(tmp_path / "h").run("get x") == "1"


def test_journal_hash_depends_on_history(tmp_path):
    a, b = Unit(tmp_path / "a"), Unit(tmp_path / "b")
    a.run("set x 1 then set y 2")
    b.run("set y 2 then set x 1")
    assert a.store.head != b.store.head and a.store.digest() == b.store.digest()


def test_deterministic_head(tmp_path):
    a, b = Unit(tmp_path / "a"), Unit(tmp_path / "b")
    for x in (a, b):
        x.run("set x 1 then incr n 3 then skill def s = get x")
    assert a.store.head == b.store.head


# ---------------------------------------------------------------- skills
def test_skill_def_run(u):
    assert u.run("skill def hi = set who $1; get who") == "OK"
    assert u.run("skill run hi bob") == "OK\nbob"


def test_skill_star_and_missing_args(u):
    u.run("skill def say = echo [$*]; echo <$1><$2>")
    assert u.run("skill run say a b") == "[a b]\n<a><b>"
    assert u.run("skill run say a") == "[a]\n<a><>"


def test_skill_def_may_contain_then(u):
    assert u.run("skill def t = echo a then b") == "OK"
    assert u.run("skill show t") == "echo a then b"


def test_skill_list_show_del(u):
    u.run("skill def b = ping then")  # a skill step "ping then" is a usage error only when run
    u.run("skill def a = ping")
    assert u.run("skill list") == "a\nb"
    assert u.run("skill show a") == "ping"
    assert u.run("skill del a") == "OK" and u.run("skill list") == "b"
    assert not u.exec("skill del a")[0].ok and not u.exec("skill show a")[0].ok


def test_skill_run_unknown(u):
    assert "no such skill" in u.exec("skill run nope")[0].out


def test_skill_failure_reports_step(u):
    u.run("skill def f = set a 1; get missing; set b 2")
    r = u.exec("skill run f")[0]
    assert not r.ok and "get missing" in r.out and u.store.kv == {"a": "1"}


def test_skill_nesting_and_depth_limit(u):
    u.run("skill def inner = incr n")
    u.run("skill def outer = skill run inner; skill run inner")
    u.run("skill run outer")
    assert u.run("get n") == "2"
    u.run("skill def loop = skill run loop")
    assert "too deep" in u.exec("skill run loop")[0].out
    assert u._depth == 0  # depth restored after failure


@pytest.mark.parametrize("step", ["snapshot x", "restore x", "verify x", "clone x", "skill def a = ping", "nonsense"])
def test_skill_forbidden_steps(u, step):
    assert not u.exec(f"skill def bad = {step}")[0].ok


def test_skill_def_del_not_runnable_inside_skill(u):
    # SKILL itself is allowed (RUN nests), but DEF/DEL are refused at run time if someone smuggled them in
    u.store.append("skill", "smuggled", ["skill def x = ping"])
    assert not u.exec("skill run smuggled")[0].ok


def test_skill_limits(u, monkeypatch):
    assert not u.exec("skill def big = " + "; ".join(["ping"] * (unit.MAX_STEPS + 1)))[0].ok
    assert u.exec("skill def ok = " + "; ".join(["ping"] * unit.MAX_STEPS))[0].ok
    monkeypatch.setattr(unit, "MAX_SKILLS", 2)
    assert u.exec("skill def a = ping")[0].ok  # 2nd skill (ok is the 1st)
    assert "library full" in u.exec("skill def b = ping")[0].out
    assert u.exec("skill def a = echo redefined")[0].ok  # redefining is fine


def test_skill_bad_names(u):
    for bad in ("skill def a b = ping", "skill def = ping", "skill def x"):
        assert not u.exec(bad)[0].ok


def test_skill_survives_reopen_and_snapshot(tmp_path):
    a = Unit(tmp_path / "a")
    a.run("skill def s = incr c")
    a.run(f"snapshot {tmp_path / 's.json'}")
    b = Unit(tmp_path / "b")
    b.run(f"restore {tmp_path / 's.json'} pubkey={a.keys.public.hex()}")
    assert b.run("skill run s") == "1"


# ---------------------------------------------------------------- calc
@pytest.mark.parametrize("expr,out", [("1+2", "3"), ("2*(3+4)", "14"), ("7//2", "3"), ("7%4", "3"), ("2**10", "1024"), ("10/4", "2.5"), ("-3+abs(-5)", "2"),
                                      ("max(1,5,3)", "5"), ("min(4,2)", "2"), ("round(2.567, 1)", "2.6"), ("0.1+0.2", "0.3")])
def test_calc(u, expr, out):
    assert u.run(f"calc {expr}") == out


@pytest.mark.parametrize("expr", ["__import__('os')", "open('x')", "().__class__", "1/0", "9**9**9", "2**100000", "x+1", "[1]", "'a'*3", "lambda: 1", "1 if 1 else 2", "(" * 300, "1+" , "a" * 300])
def test_calc_refuses(u, expr):
    assert not u.exec(f"calc {expr}")[0].ok


# ---------------------------------------------------------------- connectors
def test_file_roundtrip(u):
    assert u.run("write a.txt hello") == "OK 5 bytes"
    assert u.run("read a.txt") == "hello"
    assert u.run("write sub/dir/b.txt x") == "OK 1 bytes"
    assert u.run("files") == "a.txt\nsub/dir/b.txt"
    assert u.run("files").count("\n") == 1


def test_files_empty(u):
    assert u.run("files") == "(none)"


@pytest.mark.parametrize("name", ["../x", "/etc/passwd", "a/../../x", "..", ".", "a/..", "x" * 200, "~/x", "a\\b"])
def test_file_sandbox(u, name):
    assert not u.exec(f"read {name}")[0].ok
    assert not u.exec(f"write {name} data")[0].ok
    assert not any(p.name == "x" for p in u.home.parent.iterdir())


def test_file_symlink_escape(u, tmp_path):
    u.run("write seed.txt x")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("nope")
    os.symlink(outside, u.files.root / "link")
    assert not u.exec("read link/secret.txt")[0].ok
    assert not u.exec("write link/new.txt hi")[0].ok
    assert not (outside / "new.txt").exists()


def test_file_missing_and_large(u):
    assert "no such file" in u.exec("read zzz")[0].out
    with pytest.raises(UnitError, match="too large"):
        u.files.write("big.txt", "x" * (unit.MAX_FILE + 1))
    u.files.root.mkdir(parents=True, exist_ok=True)
    (u.files.root / "huge.txt").write_bytes(b"x" * (unit.MAX_FILE + 1))
    assert "too large" in u.exec("read huge.txt")[0].out


def test_files_not_in_journal(u):
    u.run("write a.txt hi")
    assert u.store.entries == []


def test_clock_injected(tmp_path):
    x = Unit(tmp_path / "h", clock=lambda: 0)
    assert x.run("clock") == "1970-01-01T00:00:00Z"


# ---------------------------------------------------------------- keys & snapshots
def test_key_file_mode_and_not_printed(u):
    p = u.home / "unit.key"
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    secret = json.loads(p.read_text())
    out = "\n".join(u.run(c) for c in ("status", "pubkey", "help", "log"))
    assert secret["ed25519_seed"] not in out and secret["hmac_key"] not in out


def test_key_persistent_across_open(tmp_path):
    assert Unit(tmp_path / "h").keys.public == Unit(tmp_path / "h").keys.public


def test_keys_differ_between_units(tmp_path):
    assert Unit(tmp_path / "a").keys.public != Unit(tmp_path / "b").keys.public


def test_malformed_key_file(tmp_path):
    (tmp_path / "h").mkdir()
    (tmp_path / "h" / "unit.key").write_text(json.dumps({"ed25519_seed": "00", "hmac_key": "00"}))
    with pytest.raises(UnitError):
        Unit(tmp_path / "h")


@pytest.mark.parametrize("scheme", ["ed25519", "hmac"])
def test_snapshot_verify(u, tmp_path, scheme):
    u.run("set a 1 then set b 2")
    out = u.run(f"snapshot {tmp_path / 's.json'} {scheme}")
    assert f"scheme={scheme}" in out and "entries=2" in out
    v = u.run(f"verify {tmp_path / 's.json'}")
    assert v.startswith(f"OK scheme={scheme}") and "build=same" in v and "pinned=yes" in v


def test_snapshot_refuses_overwrite_and_bad_scheme(u, tmp_path):
    p = tmp_path / "s.json"
    u.run(f"snapshot {p}")
    assert "already exists" in u.exec(f"snapshot {p}")[0].out
    assert not u.exec(f"snapshot {tmp_path / 't.json'} rsa")[0].ok


def test_snapshot_records_build_hash(u, tmp_path):
    u.run(f"snapshot {tmp_path / 's.json'}")
    doc = json.loads((tmp_path / "s.json").read_text())
    assert doc["body"]["unit"]["sha256"] == unit.source_sha256() and doc["format"] == unit.SNAPSHOT_FORMAT


def test_snapshot_from_other_build_is_flagged(u, tmp_path):
    u.run("set a 1")
    p = tmp_path / "s.json"
    doc = unit.make_snapshot(u.store, u.keys)
    doc["body"]["unit"]["sha256"] = "0" * 64
    doc["signer"], doc["sig"] = u.keys.sign("ed25519", unit.snapshot_message(doc["body"]))
    p.write_text(json.dumps(doc))
    assert "build=different" in u.run(f"verify {p}")


def _doc(u, tmp_path, scheme="ed25519"):
    u.run("set a 1 then set b 2 then set c 3")
    p = tmp_path / "base.json"
    u.run(f"snapshot {p} {scheme}")
    return json.loads(p.read_text())


def _write(tmp_path, doc, name="x.json"):
    p = tmp_path / name
    p.write_text(json.dumps(doc))
    return p


MUTATIONS = {
    "drop_entry": lambda d: d["body"]["journal"].pop(),
    "edit_value": lambda d: d["body"]["journal"][0]["a"].__setitem__(1, "evil"),
    "swap_entries": lambda d: d["body"]["journal"].insert(0, d["body"]["journal"].pop()),
    "bad_sig": lambda d: d.__setitem__("sig", "00" * 64),
    "bad_head": lambda d: d["body"].__setitem__("head", "0" * 64),
    "bad_digest": lambda d: d["body"].__setitem__("state_digest", "f" * 64),
    "bad_count": lambda d: d["body"].__setitem__("entries", 99),
    "bad_build": lambda d: d["body"]["unit"].__setitem__("sha256", "1" * 64),
    "bad_format": lambda d: d.__setitem__("format", "other/1"),
    "bad_scheme": lambda d: d.__setitem__("scheme", "none"),
    "missing_body": lambda d: d.pop("body"),
    "sig_not_hex": lambda d: d.__setitem__("sig", "zz"),
    "sig_wrong_type": lambda d: d.__setitem__("sig", 5),
    "extra_entry": lambda d: d["body"]["journal"].append({"seq": 4, "op": "set", "a": ["x", "y"], "hash": "0" * 64}),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
@pytest.mark.parametrize("scheme", ["ed25519", "hmac"])
def test_tampered_snapshot_refused(u, tmp_path, name, scheme):
    d = _doc(u, tmp_path, scheme)
    MUTATIONS[name](d)
    r = u.exec(f"verify {_write(tmp_path, d)}")[0]
    assert not r.ok and r.out.startswith("ERR")


def test_signer_swap_refused(u, tmp_path):
    d = _doc(u, tmp_path)
    attacker = os.urandom(32)
    d["signer"] = unit.ed25519_public(attacker).hex()
    d["sig"] = unit.ed25519_sign(attacker, unit.snapshot_message(d["body"])).hex()
    p = _write(tmp_path, d)
    assert not u.exec(f"verify {p}")[0].ok  # self-consistent but not our key
    assert u.exec(f"verify {p} unpinned")[0].ok  # signature itself is valid; unpinned proves nothing about who
    assert not u.exec(f"verify {p} pubkey={u.keys.public.hex()}")[0].ok


def test_rechain_edit_cannot_be_resigned(u, tmp_path):
    d = _doc(u, tmp_path)
    prev = unit.GENESIS
    d["body"]["journal"][0]["a"][1] = "evil"
    for e in d["body"]["journal"]:
        e["hash"] = unit.entry_hash(prev, e)
        prev = e["hash"]
    d["body"]["head"] = prev
    assert not u.exec(f"verify {_write(tmp_path, d)}")[0].ok


def test_hmac_unpinned_not_possible(u, tmp_path):
    d = _doc(u, tmp_path, "hmac")
    assert "cannot be unpinned" in u.exec(f"verify {_write(tmp_path, d)} unpinned")[0].out


def test_other_units_hmac_snapshot_refused(tmp_path):
    a, b = Unit(tmp_path / "a"), Unit(tmp_path / "b")
    a.run("set a 1")
    a.run(f"snapshot {tmp_path / 's.json'} hmac")
    assert not b.exec(f"verify {tmp_path / 's.json'}")[0].ok
    assert not b.exec(f"restore {tmp_path / 's.json'}")[0].ok


def test_unreadable_snapshot_inputs(u, tmp_path):
    (tmp_path / "junk").write_text("not json")
    (tmp_path / "list.json").write_text("[1,2]")
    for p in ("junk", "list.json", "missing"):
        assert not u.exec(f"verify {tmp_path / p}")[0].ok


def test_restore_flow(tmp_path):
    a, b = Unit(tmp_path / "a"), Unit(tmp_path / "b")
    a.run("set a 1 then incr n 4 then skill def s = incr n")
    a.run(f"snapshot {tmp_path / 's.json'}")
    s = tmp_path / "s.json"
    assert not b.exec(f"restore {s}")[0].ok  # not pinned
    assert b.exec(f"restore {s} pubkey={a.keys.public.hex()}")[0].ok
    assert b.store.head == a.store.head and b.store.digest() == a.store.digest()
    assert Unit(tmp_path / "b").store.head == a.store.head  # persisted
    assert b.run("incr n") == "5"  # continues the same chain
    assert "force" in b.exec(f"restore {s} pubkey={a.keys.public.hex()}")[0].out


def test_restore_force_keeps_old_journal(tmp_path):
    a, b = Unit(tmp_path / "a"), Unit(tmp_path / "b")
    a.run("set a 1")
    b.run("set other 1")
    old_head = b.store.head
    a.run(f"snapshot {tmp_path / 's.json'}")
    assert b.exec(f"restore {tmp_path / 's.json'} pubkey={a.keys.public.hex()} force")[0].ok
    assert b.store.kv == {"a": "1"}
    assert (tmp_path / "b" / f"journal.{old_head[:12]}.replaced").exists()


def test_restore_own_snapshot_into_same_home_with_force(u, tmp_path):
    u.run("set a 1")
    u.run(f"snapshot {tmp_path / 's.json'}")
    u.run("set a 2")
    u.run(f"restore {tmp_path / 's.json'} force")
    assert u.run("get a") == "1"


def test_restore_wrong_pubkey(tmp_path):
    a, b = Unit(tmp_path / "a"), Unit(tmp_path / "b")
    a.run("set a 1")
    a.run(f"snapshot {tmp_path / 's.json'}")
    assert not b.exec(f"restore {tmp_path / 's.json'} pubkey={'ab' * 32}")[0].ok
    assert b.store.entries == []


def test_empty_unit_snapshot(u, tmp_path):
    u.run(f"snapshot {tmp_path / 's.json'}")
    assert "entries=0" in u.run(f"verify {tmp_path / 's.json'}")


# ---------------------------------------------------------------- self copy
def test_hash_verb(u):
    assert u.run("hash") == unit.sha256_hex(UNIT_PY.read_bytes())


def test_clone_byte_identical(u, tmp_path):
    out = u.run(f"clone {tmp_path / 'c' / 'unit.py'}")
    assert (tmp_path / "c" / "unit.py").read_bytes() == UNIT_PY.read_bytes() and "sha256=" in out
    assert not u.exec(f"clone {tmp_path / 'c' / 'unit.py'}")[0].ok


def test_clone_is_executable_and_works(u, tmp_path):
    u.run(f"clone {tmp_path / 'unit_copy.py'}")
    r = subprocess.run([sys.executable, "-I", str(tmp_path / "unit_copy.py"), "--home", str(tmp_path / "h2"), "echo", "from", "copy"], capture_output=True, text=True)
    assert r.stdout.strip() == "from copy"


# ---------------------------------------------------------------- add-ons
def test_addon_hooks(u):
    seen = []

    class A:
        def before_step(self, s): seen.append(("b", s))
        def after_step(self, s, r): seen.append(("a", r.ok))
        def on_error(self, s, e): seen.append(("e", str(e)))

    u.add_addon(A())
    u.run("ping")
    u.exec("get nope")
    assert seen == [("b", "ping"), ("a", True), ("b", "get nope"), ("e", "no such key"), ("a", False)]


def test_broken_addon_cannot_break_core(u):
    class Bad:
        def before_step(self, s): raise RuntimeError("boom")
        def after_step(self, s, r): raise RuntimeError("boom")

    u.add_addon(Bad())
    assert u.run("ping") == "PONG"


def test_stats(u):
    u.run("ping")
    u.exec("get nope")
    assert u.stats == {"steps": 2, "errors": 1}
    assert "steps=3 errors=1" in u.run("status")


# ---------------------------------------------------------------- CLI
def test_cli_version_and_help(tmp_path):
    assert cli("version").stdout.startswith("unit 0.1.0 sha256:")
    r = cli()
    assert r.returncode == 2 and "System on a Unit" in r.stdout
    assert cli("--help").returncode == 0


def test_cli_commands_persist(tmp_path):
    h = tmp_path / "h"
    assert cli("set", "a", "hello", "world", home=h).stdout.strip() == "OK"
    assert cli("get", "a", home=h).stdout.strip() == "hello world"
    r = cli("incr n 2 then incr n 3 then get n", home=h)
    assert r.stdout.split() == ["2", "5", "5"]
    assert cli("chain", home=h).stdout.startswith("chain ok entries=3")


def test_cli_error_exit_code(tmp_path):
    r = cli("get", "nope", home=tmp_path / "h")
    assert r.returncode == 1 and "ERR no such key" in r.stderr and r.stdout == ""


def test_cli_home_env(tmp_path):
    env = dict(os.environ, UNIT_HOME=str(tmp_path / "envhome"))
    subprocess.run([sys.executable, "-I", str(UNIT_PY), "set", "a", "1"], env=env, check=True, capture_output=True, cwd=str(tmp_path))
    # -I ignores PYTHON* vars but not UNIT_HOME
    assert (tmp_path / "envhome" / "journal.jsonl").exists()


def test_cli_default_home_is_cwd_dot_unit(tmp_path):
    subprocess.run([sys.executable, "-I", str(UNIT_PY), "ping"], check=True, capture_output=True, cwd=str(tmp_path), env={k: v for k, v in os.environ.items() if k != "UNIT_HOME"})
    assert (tmp_path / ".unit" / "unit.key").exists()


def test_cli_shell_mode(tmp_path):
    r = cli("shell", home=tmp_path / "h", input="set a 1\nget a\n\nincr n then incr n\n")
    assert r.stdout.split() == ["OK", "1", "1", "2"]


def test_cli_corrupt_home_reports_error(tmp_path):
    h = tmp_path / "h"
    cli("set", "a", "1", home=h)
    (h / "journal.jsonl").write_bytes((h / "journal.jsonl").read_bytes().replace(b'"1"', b'"2"'))
    r = cli("get", "a", home=h)
    assert r.returncode == 1 and "chain broken" in r.stderr


def test_cli_missing_home_arg():
    assert cli("--home").returncode == 2


def test_cli_selftest_and_demo():
    r = cli("selftest")
    assert r.returncode == 0 and "selftest: 18/18 checks passed" in r.stdout
    r = cli("demo")
    assert r.returncode == 0 and "demo: 59/59 checks passed" in r.stdout and "FAIL" not in r.stdout


def test_selftest_and_demo_in_process():
    lines = []
    assert unit.selftest(lines.append) and unit.demo(lines.append)
    assert not any("FAIL" in l for l in lines)


def test_cli_snapshot_restore_between_homes(tmp_path):
    a, b, s = tmp_path / "a", tmp_path / "b", tmp_path / "s.json"
    cli("set", "k", "v", home=a)
    cli("snapshot", str(s), home=a)
    pub = cli("pubkey", home=a).stdout.strip()
    assert cli("restore", str(s), home=b).returncode == 1
    assert cli("restore", str(s), f"pubkey={pub}", home=b).returncode == 0
    assert cli("get", "k", home=b).stdout.strip() == "v"


def test_checks_helper_counts_failures():
    out = []
    c = unit.Checks("t", out.append)
    c("ok", True)
    c("bad", False)
    c.expect_error("raises", lambda: (_ for _ in ()).throw(UnitError("xx")), "xx")
    assert not c.finish() and out[-1].startswith("t: 2/3")
