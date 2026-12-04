#!/usr/bin/env python3
"""Standalone verifier for ORG-2 (no CAIN imports).

Re-executes the unit conversion from the shipped task rows and the capability
specification, verifies the registry chain, and recomputes every aggregate and
verdict. It does not establish that unit conversion generalises beyond this
domain, and it is not independent review.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

OK, BAD = [], []
_Q = re.compile(r"(\d+(?:\.\d+)?)\s*([a-zA-Z]+)")
_FT_IN = re.compile(r"(\d+(?:\.\d+)?)\s*(?:feet|foot|ft)\s*(?:and\s*)?(\d+(?:\.\d+)?)\s*(?:inches|inch|in)\b", re.I)


def check(name, cond, detail=""):
    (OK if cond else BAD).append(name)
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail and not cond else ""))


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(hashes):
    layer = sorted(hashes)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [hashlib.sha256((layer[i] + layer[i + 1]).encode()).hexdigest()
                 for i in range(0, len(layer), 2)]
    return layer[0] if layer else "0" * 64


def convert(text, target, mechs, base, learned):
    units = dict(base)
    for m in mechs:
        units.update(learned.get(m, {}))
    if target not in units:
        return None
    if "compound_ft_in" in mechs:
        m = _FT_IN.search(text)
        if m:
            metres = float(m.group(1)) * 0.3048 + float(m.group(2)) * 0.0254
            dim, factor = units[target]
            return metres / factor if dim == "length" else None
    pairs = _Q.findall(text)
    if not pairs:
        return None
    value, unit = float(pairs[0][0]), pairs[0][1].lower()
    if unit not in units:
        return None
    dim, factor = units[unit]
    if units[target][0] != dim:
        return None
    return value * factor / units[target][1]


def acc(rows):
    return sum(1 for r in rows if r["correct"]) / len(rows) if rows else float("nan")


def main():
    b = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent)
    man = json.loads((b / "MANIFEST.json").read_text())
    body = {k: v for k, v in man.items() if k not in ("signature", "public_key")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["public_key"])).verify(
            bytes.fromhex(man["signature"]), canon(body))
        check("manifest_signature", True)
    except Exception as e:
        check("manifest_signature", False, repr(e))
    ok = all((b / f["path"]).exists() and sha((b / f["path"]).read_bytes()) == f["sha256"]
             for f in man["files"])
    check("file_hashes", ok, f"{len(man['files'])} files")
    check("merkle_root", merkle([f["sha256"] for f in man["files"]]) == man["merkle_root"])

    report = json.loads((b / "ORG2_RUN_REPORT.json").read_text())
    reg = json.loads((b / "ORG2_REGISTRY.json").read_text())
    spec = json.loads((b / "CAPABILITY_SPEC.json").read_text())
    base = {k: tuple(v) for k, v in spec["base_units"].items()}
    learned = {m: {u: tuple(v) for u, v in d.items()} for m, d in spec["learned_units"].items()}

    prev, bad = "0" * 64, []
    for row in reg["capabilities"]:
        rb = {k: row[k] for k in ("cap_id", "name", "generation", "parents", "limitations",
                                  "evidence", "state", "created_at", "prev_hash")}
        rb["mechanisms"] = row["mechanisms"]
        h = hashlib.sha256((prev + sha(canon(rb))).encode()).hexdigest()
        if row["prev_hash"] != prev or row["entry_hash"] != h:
            bad.append(row["cap_id"])
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(reg["public_key"])).verify(
                bytes.fromhex(row["signature"]), canon({**rb, "entry_hash": row["entry_hash"]}))
        except Exception:
            bad.append(row["cap_id"] + ":sig")
        prev = row["entry_hash"]
    check("registry_chain_and_signatures", not bad, str(bad[:4]))
    verified = [c for c in reg["capabilities"] if c["state"] == "VERIFIED"]
    check("every_inherited_capability_passed_gates",
          all(c["evidence"].get("gates_passed") for c in verified), str(len(verified)))
    imported = [c for c in verified if c["evidence"].get("imported_from") == "ORG-1"]
    check("cross_campaign_import_present", len(imported) >= 2, str(len(imported)))

    # re-execute conversion on every holdout row
    stacks = report["stacks"]
    reexec_ok = True
    agg_ok = True
    for salt in ("primary", "replication"):
        for fam, arms in report["holdout"][salt].items():
            for label, value in arms.items():
                rows = json.loads((b / f"ORG2_ROWS_holdout_{salt}_{fam}_{label}.json").read_text())
                mechs = stacks[label]
                for r in rows:
                    pred = convert(r["text"], r["target"], mechs, base, learned)
                    good = pred is not None and abs(pred - r["truth"]) <= 1e-6 * max(1.0, abs(r["truth"]))
                    if good != r["correct"]:
                        reexec_ok = False
                    if r["correct"] != good:
                        agg_ok = False
                if abs(round(acc(rows), 4) - value) > 1e-9:
                    agg_ok = False
    check("conversion_re_executes_on_holdout_rows", reexec_ok)
    check("holdout_aggregates_recompute", agg_ok)

    tr_ok = True
    for salt in ("primary", "replication"):
        rows = json.loads((b / f"ORG2_ROWS_transfer_{salt}.json").read_text())
        rec = report["transfer"]["holdout"][salt]
        for arm in ("seed", "inherited"):
            if abs(round(acc(rows[arm]), 4) - rec[arm]) > 1e-9:
                tr_ok = False
    check("transfer_arithmetic", tr_ok)
    check("transfer_verdict_follows_threshold",
          (report["transfer"]["verdict"] == "SUPPORTED")
          == all(v["gain"] >= 0.10 for v in report["transfer"]["holdout"].values()))

    comp_rows = json.loads((b / "ORG2_ROWS_composition.json").read_text())
    table = {k: round(acc(v), 4) for k, v in comp_rows.items()}
    check("composition_aggregates_recompute", table == report["composition"]["table"])
    expect = table["inherited"] >= max(table["table_len"], 0) if False else \
        table["inherited"] >= max(table["len_only"], table["mass_only"], table["time_only"]) + 0.02
    check("composition_verdict_follows_rule", expect == report["composition"]["beats_best_component_by_2pp"])

    seq = [g for g in ("G0", "G1", "G2", "G3") if g in report["rsi1"]["holdout_mean_by_generation"]["primary"]]
    fams = ("len_imp", "mass_imp", "time_big", "mixed", "target_shift")
    mono_ok = True
    for salt in ("primary", "replication"):
        means = []
        for gen in seq:
            vals = [acc(json.loads((b / f"ORG2_ROWS_holdout_{salt}_{fam}_{gen}.json").read_text()))
                    for fam in fams]
            means.append(round(sum(vals) / len(vals), 4))
        if means != [report["rsi1"]["holdout_mean_by_generation"][salt][g] for g in seq]:
            mono_ok = False
        if not all(means[i + 1] >= means[i] for i in range(len(means) - 1)):
            mono_ok = False
    check("rsi1_table_and_monotonicity", mono_ok)

    r2 = report["rsi2"]
    check("rsi2_measurement_accounting",
          r2["voi"]["measurements"] == len(r2["voi"]["trace"])
          and r2["fixed"]["measurements"] == len(r2["fixed"]["trace"]))
    r2e = bool(r2["voi"]["verified"] and r2["voi"]["measurements"] < r2["fixed"]["measurements"]
               and (not r2["fixed"]["verified"] or r2["voi"]["dev"] >= r2["fixed"]["dev"] - 1e-9))
    check("rsi2_verdict_follows_rule", (r2["verdict"] == "SUPPORTED") == r2e)

    r3 = report["rsi3"]
    if r3.get("verdict") == "NOT_TESTABLE":
        check("rsi3_not_testable_has_reason", bool(r3.get("reason")) and len(r3.get("unsolved_families", [])) <= 1)
        r3e = True
    else:
        r3e = bool(r3["selected"]["verified"]
               and r3["selected_measurements"] < r3["reference_measurements"]
               and (not r3["reference"]["verified"]
                    or r3["selected"]["dev"] >= r3["reference"]["dev"] - 1e-9))
        check("rsi3_verdict_follows_rule", (r3["verdict"] == "SUPPORTED") == r3e)
    check("status_line_present", "AGI: NOT ESTABLISHED" in report["status"])
    print(f"\n{len(OK)} passed, {len(BAD)} failed")
    return 0 if not BAD else 1


if __name__ == "__main__":
    sys.exit(main())
