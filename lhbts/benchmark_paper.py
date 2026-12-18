"""Check the paper's kappa = 128 parameter sets from honest runs, as JSON.

    python3 -m lhbts.benchmark_paper --output-dir benchmark-results

For every row without reduction losses (Table 6, and the rows of the variant
without bit dropping that the code keeps) and every L-HBTSopt row with them
(Table 7), run dealer key generation and an honest signing session under the
verification bounds of Table 2 / Theorem 4.2, with which the paper selected and
sized the rows. Record the byte lengths of the encoded public key, signature
and both protocol messages, compare them with the sizes printed in Tables 6
and 7, and record how close the honest signature came to each bound. Sizes
exclude the 21-byte wire header, as in the paper's size accounting
(Section 6.2), and are in KB (1000 bytes), as printed.

Running times come from the C core (c/README.md, bench-compare/README.md);
pure Python is far too slow for them.
"""

import argparse
import json
import math
import platform
import sys
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from time import perf_counter_ns

from .paper import PARTIES, PRINTED_NO_LOSSES, PRINTED_WITH_LOSSES, SETTINGS, paper_parameters
from .sampling import DeterministicRandomSource, SystemRandomSource
from .scheme import Scheme

MESSAGE = b"LHBTS benchmark message"
SIZES = ("public_key", "signature", "round1", "round2")


def log(text):
    sys.stderr.write("[%s] %s\n" % (datetime.now().strftime("%H:%M:%S"), text))
    sys.stderr.flush()


def kb(size):
    """Bytes in KB (1000 bytes), rounded half up to one decimal as printed."""
    return float((Decimal(size) / 1000).quantize(Decimal("0.1"), ROUND_HALF_UP))


def spread(parties, size):
    """size distinct party indices spread over 1..parties."""
    return tuple(1 + k * parties // size for k in range(size))


def measure(setting, optimized, losses, parties, full_set_max, rng):
    # |SS| = N stresses the correctness bounds; larger N use a small set.
    full = parties <= full_set_max
    params = paper_parameters(optimized, parties, threshold=parties if full else 3,
                              setting=setting, losses=losses)
    scheme = Scheme(params, optimized=optimized)
    pk, shares = scheme.keygen(rng)
    selected = tuple(range(1, parties + 1)) if full else spread(parties, 3)
    signers = {i: scheme.signer(pk, shares[i - 1], rng) for i in selected}
    commitments = {i: signers[i].sign1(b"sizes", MESSAGE) for i in selected}
    responses = {i: signers[i].sign2(b"sizes", commitments) for i in selected}
    signature = scheme.combine(pk, MESSAGE, commitments, responses)
    if not scheme.verify(pk, MESSAGE, signature):
        raise RuntimeError("honest signature rejected")
    encoded = scheme.encode_signature(signature)
    if not scheme.verify(scheme.decode_public_key(scheme.encode_public_key(pk)), MESSAGE, encoded):
        raise RuntimeError("encoded signature rejected")
    lengths = scheme.encoded_lengths()
    header = lengths["header"]
    measured = {
        "public_key": len(scheme.encode_public_key(pk)) - header,
        "signature": len(encoded) - header,
        "round1": len(scheme.encode_commitment(commitments[selected[0]])) - header,
        "round2": len(scheme.encode_response(responses[selected[0]])) - header,
    }
    if measured["signature"] != lengths["signature"] - header:
        raise RuntimeError("signature length differs from the fixed codec length")
    sizes_kb = {key: kb(value) for key, value in measured.items()}

    # How close the honest signature came to each bound (1.0 = rejected).
    norms, bounds = scheme.signature_norms(pk, MESSAGE, signature), scheme.bounds
    margins = {"response": math.sqrt(norms["response"]) / bounds.response}
    if optimized:
        margins.update(nonce2=math.sqrt(norms["nonce2"]) / bounds.nonce2,
                       hint=norms["hint"] / bounds.hint, hint_norm=norms["hint"])
    row = {
        "setting": setting, "variant": "optimized" if optimized else "base",
        "losses": losses, "parties": parties, "signers": len(selected), "verified": True,
        "parameters": params.to_dict(), "bounds": vars(bounds),
        "payload_bytes": measured, "payload_kb": sizes_kb,
        "communication_kb": kb(measured["round1"] + measured["round2"]),
        "honest_margins": margins,
    }
    if optimized:  # The paper prints sizes for L-HBTSopt only.
        printed = (PRINTED_WITH_LOSSES if losses else PRINTED_NO_LOSSES)[setting][parties][2:]
        row["printed_kb"] = dict(zip(SIZES, printed))
        row["matches_printed"] = tuple(sizes_kb[key] for key in SIZES) == printed
    return row


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output-dir", type=Path, default=Path("benchmark-results"))
    parser.add_argument("--settings", default=",".join(sorted(SETTINGS)),
                        help="comma-separated query-count settings")
    parser.add_argument("--full-set-max", type=int, default=64,
                        help="size runs use all N signers up to this N")
    parser.add_argument("--seed", help="hexadecimal deterministic TEST seed; default OS randomness")
    args = parser.parse_args(argv)
    settings = tuple(x for x in args.settings.split(",") if x)
    if not settings or any(s not in SETTINGS for s in settings):
        parser.error("invalid settings")
    rng = (DeterministicRandomSource(bytes.fromhex(args.seed)) if args.seed
           else SystemRandomSource())
    report = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "randomness": "deterministic TEST seed" if args.seed else "OS CSPRNG",
        "config": {"settings": settings, "full_set_max": args.full_set_max},
        "rows": [],
    }
    for setting in settings:
        for optimized, losses in ((False, False), (True, False), (True, True)):
            for parties in PARTIES:
                start = perf_counter_ns()
                report["rows"].append(measure(setting, optimized, losses, parties,
                                              args.full_set_max, rng))
                log("%s %s%s N=%d (%.0f s)" % (setting, "opt" if optimized else "base",
                                               "-losses" if losses else "", parties,
                                               (perf_counter_ns() - start) / 1e9))
    checked = [row for row in report["rows"] if "matches_printed" in row]
    report["all_match_printed"] = all(row["matches_printed"] for row in checked)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "lhbts-benchmarks.json").write_text(json.dumps(report, indent=2) + "\n")
    log("wrote %s: %d of %d printed rows match" % (
        args.output_dir / "lhbts-benchmarks.json",
        sum(row["matches_printed"] for row in checked), len(checked)))


if __name__ == "__main__":
    main()
