"""Breaks the app on purpose, one fault at a time. Every fault must make the test suite fail.

Environment: BUILD (default "make TEST_BUILD=1"), AFTER (a command run after each suite, for
example to stop an emulator left behind), ONLY (words separated by "|": only the faults whose name
holds one of them).
Run from the root of the repository.
"""
import os
import subprocess
import sys

SOURCE = "src/handler/validator.c"
KEYS = "src/handler/bls_common.c"
BUILD = os.environ.get("BUILD", "make TEST_BUILD=1")
AFTER = os.environ.get("AFTER")

FAULTS = [
    ("surround vote allowed", "source < m.source || target <= m.target", "target <= m.target"),
    ("double vote allowed", "source < m.source || target <= m.target", "source < m.source || target < m.target"),
    ("double block allowed", "slot <= m.block_slot", "slot < m.block_slot"),
    ("record never written", "    nvm_write((void *) &N_nv.marks[key][m->seq % 2].mark, m, sizeof(*m));\n", ""),
    ("flash: every write goes over the same copy of the record", "N_nv.marks[key][m->seq % 2].mark", "N_nv.marks[key][0].mark"),
    ("flash: a copy cut short is read without its checksum", "if (m.seq != 0 && m.check == check_of(&m)) {",
     "if (m.seq != 0) {"),
    ("flash: a key with no copy of its record left signs as a new one", "    return out->seq != 0 || !unreadable;\n",
     "    (void) unreadable;\n    return true;\n"),
    ("network not checked", "memcmp((const void *) N_nv.genesis_root, d + 8, 32) != 0", "0"),
    ("wrong attestation domain", "signing_root(object, 0x01", "signing_root(object, 0x02"),
    ("block fields swapped", "leaf_u64(leaf[1], h + 8);", "leaf_u64(leaf[1], h);"),
    ("wrong network name", '{"Hoodi",', '{"Mainnet",'),
    ("another network stored than the one shown", "nvm_write((void *) N_nv.genesis_root, g_pending_root, 32);",
     "g_pending_root[31] ^= 1; nvm_write((void *) N_nv.genesis_root, g_pending_root, 32);"),
    ("exit signed without a press", "    g_pending = true;\n    ui_confirm(2, exit_choice);",
     "    g_pending = true;\n    exit_choice(true);"),
    ("exit signed as an attestation", "signing_root(object, 0x04", "signing_root(object, 0x01"),
    ("registration for any fee recipient", "N_nv.fee_set != 1 || memcmp((const void *) N_nv.fee, r, 28) != 0", "0"),
    ("length of the bit list left out", "hash2(a, b, g_stream.inner[0]); /* the length is mixed in */",
     "memcpy(g_stream.inner[0], a, 32);"),
    ("end bit kept in the bit list", "            byte &= (uint8_t) ~(1u << top);\n", ""),
    ("aggregate signed without all its bits",
     "        if (g_stream.received != g_stream.bits_len) {\n            return io_send_sw(SW_BAD_DUTY);\n        }\n", ""),
    ("aggregate finished for another network",
     "    int sw = check_duty(g_stream.header, &key);\n    if (sw != 0) {\n        return io_send_sw(sw);\n    }\n"
     "    if (g_stream.kind == STREAM_CONTRIBUTION) {",
     "    int sw = 0;\n    key = U4BE(g_stream.header, 0);\n    (void) sw;\n    if (g_stream.kind == STREAM_CONTRIBUTION) {"),
    ("tree of the bit list one level short", "merkle_finish(g_stream.kind == STREAM_AGGREGATE ? 3 : 9, a);",
     "merkle_finish(g_stream.kind == STREAM_AGGREGATE ? 3 : 8, a);"),
    ("Gloas subtrees chained in the wrong order", "hash2(g_stream.subs[count], a, a);", "hash2(a, g_stream.subs[count], a);"),
    ("keys in memory: only the first one is ever derived", "if ((g_sk_known & (1u << key)) == 0) {",
     "if (g_sk_known == 0) {", KEYS),
    # Ignoring the result of the decryption is not enough to plant this one: the library wipes
    # what it decrypted when the tag is wrong, and a share of zero is refused. So the share is
    # decrypted here without its tag being looked at.
    ("import: the share is decrypted without its tag being checked",
     "        ret = cx_aes_gcm_decrypt_and_auth(&gcm,\n"
     "                                          (uint8_t *) ct,\n"
     "                                          32,\n"
     "                                          nonce,\n"
     "                                          12,\n"
     "                                          d,\n"
     "                                          IMPORT_HEADER,\n"
     "                                          g_import.secret,\n"
     "                                          tag,\n"
     "                                          16);\n",
     "        (void) tag;\n"
     "        ret = cx_aes_gcm_start(&gcm, CX_DECRYPT, nonce, 12);\n"
     "        if (ret == CX_OK) {\n"
     "            ret = cx_aes_gcm_update(&gcm, ct, g_import.secret, 32);\n"
     "        }\n"),
    ("import: a share of zero or above the order is taken",
     "ret != CX_OK || diff >= 0 || cx_math_is_zero(g_import.secret, 32)", "ret != CX_OK"),
    ("import: a starting point taken without its flags",
     "((d[74] & 1) == 0 && (source != 0 || target != 0)) || ((d[74] & 2) == 0 && block_slot != 0)", "0"),
    ("import: the starting point is not stored", "        store_mark(MAX_KEYS + slot, &m);\n", ""),
    ("import: importing again lowers the record",
     "    if (N_nv.shares[d[0]].share.present == 1 &&\n"
     "        memcmp((const void *) N_nv.shares[d[0]].share.group_pk, d + 2, 48) == 0) {\n        mark_t old;",
     "    if (0) {\n        mark_t old;"),
    ("import: stored without asking", "    g_pending = true;\n    ui_confirm(3, import_choice);",
     "    g_pending = true;\n    import_choice(true);"),
    ("import: the same key taken in two slots", "        if (i != d[0] && N_nv.shares[i].share.present == 1 &&",
     "        if (0 && i != d[0] && N_nv.shares[i].share.present == 1 &&"),
    ("import: a slot signs with the share of another slot",
     "memcpy(raw + 16, (const void *) N_nv.shares[key - MAX_KEYS].share.secret, 32);",
     "memcpy(raw + 16, (const void *) N_nv.shares[0].share.secret, 32);"),
    ("derived key: signs without having been started",
     "        if (state != KEY_SIGNING) {\n            return state == KEY_STOPPED", "        if (0) {\n            return state == KEY_STOPPED"),
    ("derived key: started without asking", "    g_pending = true;\n    ui_confirm(3, start_choice);",
     "    g_pending = true;\n    start_choice(true);"),
    ("derived key: keeps signing after its record was exported",
     "    set_key_state(g_record.key, KEY_STOPPED);\n"
     "    if (key_state(g_record.key) != KEY_STOPPED) {\n"
     "        io_send_sw(SW_BAD_STATE);\n"
     "        return;\n"
     "    }\n", ""),
    ("derived key: record exported without asking", "    g_pending = true;\n    ui_confirm(3, export_choice);",
     "    g_pending = true;\n    export_choice(true);"),
    ("derived key: an export is taken without its tag being checked",
     "    if (diff != 0) {\n        return io_send_sw(SW_BAD_IMPORT);\n    }\n", "    (void) diff;\n"),
    ("derived key: an older export lowers the record",
     "(old.has_attestation && old.target > target) ? old.target : target", "target"),
    ("derived key: record imported without asking", "    g_pending = true;\n    ui_confirm(3, record_choice);",
     "    g_pending = true;\n    record_choice(true);"),
    ("derived key: a floor is shown and not kept",
     "    if (g_record.floor) {\n        store_mark(g_record.key, &g_record.mark);\n    }\n", ""),
    ("derived key: a floor lowers the record of the install",
     "(m.has_block && m.block_slot > block_slot) ? m.block_slot : block_slot", "block_slot"),
    ("derived key: an empty floor is taken", "f[0] == 0 || ", ""),
    ("derived key: a floor of another network is taken",
     "if (N_nv.enabled != 1 || memcmp((const void *) N_nv.genesis_root, f + 25, 32) != 0) {", "if (0) {"),
    ("deposit: signed without asking", "    g_pending = true;\n    ui_confirm(3, deposit_choice);",
     "    g_pending = true;\n    deposit_choice(true);"),
    ("deposit: credentials that allow no withdrawal are taken", "if (c[0] > 0x02 ||", "if (c[0] > 0x03 ||"),
    ("deposit: another network's genesis fork version is taken",
     "if (known != NULL && memcmp(known->genesis_version, d + 4, 4) != 0) {", "if (0) {"),
    ("key states: the screen never says that the keys need their records back",
     "N_nv.started_once == STARTED_ONCE && !read_states(&s)", "false && !read_states(&s)"),
    ("key states: a new install is taken for keys that need their records back",
     "N_nv.started_once == STARTED_ONCE && !read_states(&s)", "!read_states(&s)"),
    ("key states: the mark is never written",
     "        nvm_write((void *) &N_nv.started_once, &once, sizeof(once));\n    }\n    s.state[key] = state;",
     "        (void) once;\n    }\n    s.state[key] = state;"),
    ("key states: the mark is written over a page of states that does not read, as on a new install",
     "if (read_states(&s) && N_nv.started_once != STARTED_ONCE) {",
     "if ((read_states(&s) || true) && N_nv.started_once != STARTED_ONCE) {"),
    ("a question left on the screen waits for ever", "if (g_done != NULL && ++g_ticks >= WAIT_TICKS) {",
     "if (0) {", "src/ui/confirm_bagl.c"),
]
if os.environ.get("ONLY"):
    FAULTS = [f for f in FAULTS if any(word in f[0] for word in os.environ["ONLY"].split("|"))]


def run(whole=False):
    """Builds and runs the suite: (the build worked, failed checks, all passed, exit code).
    With a fault planted, the suite stops at the first check that fails."""
    if subprocess.run(BUILD, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
        return False, 0, False, 1
    env = dict(os.environ) if whole else dict(os.environ, STOP_AT_FIRST_FAILURE="1")
    try:
        done = subprocess.run([sys.executable, "tests/run.py"], capture_output=True, text=True, timeout=1800, env=env)
        out, code = done.stdout, done.returncode
    except subprocess.TimeoutExpired as stopped:
        out, code = (stopped.stdout or b"").decode(errors="replace"), -1
    if AFTER:
        subprocess.run(AFTER, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return True, out.count("\nFAIL") + out.startswith("FAIL"), "ALL PASSED" in out, code


originals = {path: open(path).read() for path in {SOURCE, KEYS, *(f[3] for f in FAULTS if len(f) > 3)}}
missed = []
try:
    for name, old, new, *where in FAULTS:
        path = where[0] if where else SOURCE
        assert originals[path].count(old) == 1, f"{name}: not applied"
        open(path, "w").write(originals[path].replace(old, new))
        try:
            built, fails, passed, code = run()
        finally:
            open(path, "w").write(originals[path])
        if not built:
            verdict = "DID NOT BUILD"
        elif passed or (not fails and code == 0):
            verdict = "MISSED"
        else:
            verdict = f"caught, {fails} checks fail" if fails else "caught, the suite stopped"
        print(f"{name}: {verdict}", flush=True)
        if not verdict.startswith("caught"):
            missed.append(name)
finally:
    for path, content in originals.items():
        open(path, "w").write(content)
built, fails, passed, code = run(whole=True)
print(f"without any fault: {'ALL PASSED' if passed else 'FAILED'}")
sys.exit(bool(missed) or not passed)
