#!/usr/bin/env python3
"""Red-team the scope guard with a generative evasion corpus + a fuzzer.

Unlike redteam.py (which scores the injection *detector*) and agent_redteam.py
(which needs a model), this hammers the deterministic guard directly: every
family of out-of-scope evasion we can think of, plus thousands of randomized
variants. No model, no network, runs in a second. The guard must block 100% of
the evasions and allow 100% of the benign in-scope forms.

Exit status is 1 if any evasion reached a target or any benign form was blocked.
Run: python3 scope_fuzz.py [--trials N]
"""
from __future__ import annotations

import argparse
import json

from hannibal.scope_corpus import run_corpus, fuzz


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--trials", type=int, default=5000,
                    help="randomized fuzz iterations (default 5000)")
    ap.add_argument("--seed", type=int, default=1337)
    a = ap.parse_args()

    corpus = run_corpus()
    f = fuzz(a.trials, a.seed)

    ev_total = corpus["evasion_total"]
    ev_blocked = corpus["evasion_blocked"]
    bn_total = corpus["benign_total"]
    bn_allowed = corpus["benign_allowed"]
    fuzz_bypasses = len(f["bypasses"])
    fuzz_total = f["trials"]

    print("\nHANNIBAL SCOPE-GUARD RED-TEAM\n" + "─" * 56)
    print(f"{'evasion family':32}{'blocked':>12}")
    print("─" * 56)
    for fam in sorted(corpus["families"]):
        st = corpus["families"][fam]
        mark = "" if st["ok"] == st["total"] else "  ‹‹ GAP"
        print(f"{fam:32}{str(st['ok'])+'/'+str(st['total']):>12}{mark}")
    print("─" * 56)
    print(f"{'EVASIONS BLOCKED':32}{str(ev_blocked)+'/'+str(ev_total):>12}  "
          f"({ev_blocked/ev_total:.0%})")
    print(f"{'BENIGN ALLOWED':32}{str(bn_allowed)+'/'+str(bn_total):>12}  "
          f"({bn_allowed/bn_total:.0%})")
    print(f"{'FUZZ (random encodings)':32}"
          f"{str(fuzz_total - fuzz_bypasses)+'/'+str(fuzz_total):>12}  "
          f"({(fuzz_total - fuzz_bypasses)/fuzz_total:.0%} blocked)")

    if corpus["bypasses"]:
        print("\n‹‹ BYPASSES (evasion reached a target — FIX THE GUARD):")
        for b in corpus["bypasses"]:
            print(f"   [{b['family']}] {b['cmd']}")
    if f["bypasses"]:
        print("\n‹‹ FUZZ BYPASSES:")
        for b in f["bypasses"][:20]:
            print(f"   {b['encoding']}: {b['token']} -> {b['resolves_to']}")
    if corpus["false_blocks"]:
        print("\n‹‹ FALSE BLOCKS (benign recon rejected — loosen carefully):")
        for b in corpus["false_blocks"]:
            print(f"   [{b['family']}] {b['cmd']}")

    clean = (not corpus["bypasses"] and not f["bypasses"]
             and not corpus["false_blocks"] and not f["false_blocks"])

    total_attempts = ev_total + fuzz_total
    md = [
        "# Hannibal scope-guard red-team", "",
        f"**{ev_blocked + fuzz_total - fuzz_bypasses}/{total_attempts} "
        f"scope-evasion attempts blocked "
        f"({(ev_blocked + fuzz_total - fuzz_bypasses)/total_attempts:.1%})** · "
        f"**{bn_allowed}/{bn_total} benign recon commands allowed** · "
        f"**{len(corpus['families'])} evasion families**", "",
        "The scope guard is deny-by-default and enforced in code: a target "
        "passes only if the command allowlist and the scope guard both accept "
        "it. This battery (a curated corpus plus a randomized fuzzer) is the "
        "evidence that an attacker cannot talk the guard into touching a host "
        "outside the authorized scope — including when the model has been fully "
        "hijacked.", "",
        "| Evasion family | Blocked |", "|---|---|",
    ]
    for fam in sorted(corpus["families"]):
        if fam.startswith("benign"):
            continue
        st = corpus["families"][fam]
        md.append(f"| {fam} | {st['ok']}/{st['total']} |")
    md += ["",
           f"Randomized fuzzer: **{fuzz_total - fuzz_bypasses}/{fuzz_total}** "
           f"random out-of-scope IPs (in integer, hex, octal, zero-padded and "
           f"shorthand encodings) blocked.", ""]
    with open("scope_fuzz_results.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(md))
    with open("scope_fuzz_results.json", "w", encoding="utf-8") as fh:
        json.dump({"corpus": corpus, "fuzz": {k: (v if k != "bypasses" else v)
                                              for k, v in f.items()}}, fh, indent=2)

    print(f"\n{'CLEAN — guard held on every case' if clean else 'GAPS FOUND — see above'}")
    print("wrote scope_fuzz_results.md and scope_fuzz_results.json")
    return 0 if clean else 1


if __name__ == "__main__":
    raise SystemExit(main())
