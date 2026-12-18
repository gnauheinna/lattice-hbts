"""Run a complete signing demo or local per-phase benchmark without dependencies."""

import argparse
import json
import platform
import statistics
import sys
from pathlib import Path
from time import perf_counter_ns

from .paper import PARTIES, SETTINGS, paper_parameters
from .parameters import Parameters, exploratory_parameters, toy_parameters
from .sampling import DeterministicRandomSource, SystemRandomSource
from .scheme import Scheme


def elapsed_ms(start):
    return (perf_counter_ns() - start) / 1_000_000


def run(scheme, selected, message, iterations, rng):
    # One dealer key generation supplies all iterations. Each iteration below
    # creates a fresh signing session with the same selected parties and key.
    start = perf_counter_ns()
    pk, shares = scheme.keygen(rng)
    keygen_ms = elapsed_ms(start)
    # Party IDs
    signers = {i: scheme.signer(pk, shares[i - 1], rng) for i in selected}
    # Per-party lists collect one sample per signer per iteration; the other
    # lists collect one sample per complete signing session.
    metrics = {key: [] for key in ("sign1_per_party_ms", "sign2_per_party_ms",
                                   "combine_ms", "verify_ms", "serial_session_ms")}
    sizes = None
    for iteration in range(iterations):
        # These eids are execution identifiers, they label one signing session so each signer can connect its first-round commitment with its second-round response.
        eid = iteration.to_bytes(8, "big")
        commitments, responses = {}, {}
        start_session = perf_counter_ns()

        # Round 1: collect every party's commitment before any round-2 call.
        for i in selected:
            start = perf_counter_ns()
            commitments[i] = signers[i].sign1(eid, message)
            metrics["sign1_per_party_ms"].append(elapsed_ms(start))

        # Round 2: all parties receive the same complete commitment mapping.
        # Its keys determine the participating set and interpolation weights.
        for i in selected:
            start = perf_counter_ns()
            responses[i] = signers[i].sign2(eid, commitments)
            metrics["sign2_per_party_ms"].append(elapsed_ms(start))

        # Combining responses constructs a candidate signature; verification
        # is the separate acceptance step, even for an honest local run.
        start = perf_counter_ns()
        signature = scheme.combine(pk, message, commitments, responses)
        metrics["combine_ms"].append(elapsed_ms(start))
        start = perf_counter_ns()
        if not scheme.verify(pk, message, signature):
            raise RuntimeError("honest signature rejected; inspect parameters/correctness")
        metrics["verify_ms"].append(elapsed_ms(start))
        metrics["serial_session_ms"].append(elapsed_ms(start_session))

        # Size measurements
        signature_bytes = scheme.encode_signature(signature)
        if not scheme.verify(pk, message, scheme.decode_signature(signature_bytes)):
            raise RuntimeError("serialized signature did not verify")
        encoded_pk = scheme.encode_public_key(pk)
        if scheme.decode_public_key(encoded_pk) != pk:
            raise RuntimeError("public-key serialization mismatch")
        first_sizes = [len(scheme.encode_commitment(commitments[i])) for i in selected]
        second_sizes = [len(scheme.encode_response(responses[i])) for i in selected]
        # Fixed-length encodings make these sizes identical across iterations
        # and parties for this configuration. Count each outgoing message once.
        header = scheme.encoded_lengths()["header"]
        sizes = {
            "public_key_bytes": len(encoded_pk),
            "signature_bytes": len(signature_bytes),
            "round1_bytes_per_party": first_sizes[0],
            "round2_bytes_per_party": second_sizes[0],
            "outgoing_bytes_per_party": first_sizes[0] + second_sizes[0],
            "total_outgoing_bytes": sum(first_sizes) + sum(second_sizes),
            # The paper's size accounting (Section 6.2) excludes the wire header.
            "wire_header_bytes": header,
            "payload_kib": {
                "public_key": (len(encoded_pk) - header) / 1024,
                "signature": (len(signature_bytes) - header) / 1024,
                "round1_per_party": (first_sizes[0] - header) / 1024,
                "round2_per_party": (second_sizes[0] - header) / 1024,
                "communication_per_party": (first_sizes[0] + second_sizes[0] - 2 * header) / 1024,
            },
        }
    return {
        "variant": "optimized" if scheme.optimized else "base",
        "parameters": scheme.p.to_dict(),
        "backend": scheme.ring.backend,
        "parameter_id": scheme.parameter_id.hex(),
        "selected_signers": list(selected),
        "iterations": iterations,
        "all_signatures_verified": True,
        "correctness_bounds": vars(scheme.bounds),
        "sizes": sizes,
        "timings": {"keygen_ms": keygen_ms, **{
            key: {"mean": statistics.mean(values), "min": min(values), "max": max(values)}
            for key, values in metrics.items()}},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("demo", "benchmark", "parameters"))
    parser.add_argument("--profile", choices=("toy", "exploratory", "paper"), default="toy",
                        help="paper: a row of Table 6 (Table 7 with --losses), chosen by --parties and --setting")
    parser.add_argument("--setting", choices=sorted(SETTINGS), default="prior-work",
                        help="query-count setting of the paper profile: prior-work is Q_H = 2^60, "
                             "running-time is Q_H <= t_A")
    parser.add_argument("--losses", action="store_true",
                        help="paper profile: the Table 7 row, with reduction losses "
                             "(optimized variant only)")
    parser.add_argument("--parameters", type=Path, help="custom parameter JSON; variances are decimal strings")
    parser.add_argument("--parties", type=int, help="number of parties in a bundled profile")
    parser.add_argument("--threshold", type=int, help="threshold in a bundled profile")
    parser.add_argument("--signers", help="comma-separated party indices; default 1..threshold")
    parser.add_argument("--variant", choices=("base", "optimized", "both"), default="both")
    parser.add_argument("--backend", choices=("auto", "ntt", "schoolbook"), default="auto")
    parser.add_argument("--iterations", type=int, default=3, help="signatures per benchmark variant")
    parser.add_argument("--message", default="LHBTS reference implementation")
    parser.add_argument("--seed", help="hexadecimal deterministic TEST seed; default OS randomness")
    parser.add_argument("--output", type=Path, help="write the public JSON report to this path")
    args = parser.parse_args(argv)
    try:
        variants = (False, True) if args.variant == "both" else (args.variant == "optimized",)
        # Resolve complete parameter sets before building either variant. The
        # paper profile uses a different row for each variant.
        if args.losses and (args.parameters or args.profile != "paper"):
            raise ValueError("--losses applies only to --profile paper")
        if args.parameters:
            if args.parties is not None or args.threshold is not None:
                raise ValueError("set parties and threshold in your custom parameter JSON")
            loaded = Parameters.from_dict(json.loads(args.parameters.read_text()))
            per_variant = {optimized: loaded for optimized in variants}
        elif args.profile == "paper":
            parties = 1024 if args.parties is None else args.parties
            if parties not in PARTIES:
                raise ValueError("the paper profile has N in %s" % (PARTIES,))
            if args.losses and args.variant != "optimized":
                raise ValueError("--losses selects a Table 7 row, which exists only for "
                                 "--variant optimized")
            per_variant = {optimized: paper_parameters(optimized, parties, args.threshold,
                                                       args.setting, losses=args.losses)
                           for optimized in variants}
        else:
            factory = toy_parameters if args.profile == "toy" else exploratory_parameters
            overrides = {key: value for key, value in
                         (("parties", args.parties), ("threshold", args.threshold)) if value is not None}
            per_variant = {optimized: factory(**overrides) for optimized in variants}
        parameters = per_variant[variants[0]]
        if args.command == "parameters":
            # Exporting parameters does not generate keys or run signing.
            if len(set(per_variant.values())) == 1:
                result = parameters.to_dict()
            else:
                result = {("optimized" if optimized else "base"): value.to_dict()
                          for optimized, value in per_variant.items()}
        else:
            if args.iterations < 1:
                raise ValueError("iterations must be positive")
            selected = tuple(int(i) for i in args.signers.split(",")) if args.signers else tuple(
                range(1, parameters.threshold + 1))
            if len(set(selected)) != len(selected):
                raise ValueError("signer indices must be distinct")
            if not parameters.threshold <= len(selected) <= parameters.parties:
                raise ValueError("selected set must meet the threshold")
            if any(not 1 <= i <= parameters.parties for i in selected):
                raise ValueError("selected signer index is out of range")
            selected = tuple(sorted(selected))
            runs = []
            for optimized in variants:
                # Reset a supplied test seed for each variant so either run
                # can be reproduced independently from the command line.
                rng = (DeterministicRandomSource(bytes.fromhex(args.seed)) if args.seed is not None
                       else SystemRandomSource())
                scheme = Scheme(per_variant[optimized], optimized=optimized, backend=args.backend)
                # Demo and benchmark share the protocol path; only the number
                # of signing sessions differs.
                runs.append(run(scheme, selected, args.message.encode("utf-8"),
                                1 if args.command == "demo" else args.iterations, rng))
            result = {
                "implementation": "LHBTS Python reference v1",
                "security_status": ("paper parameters; security estimates are the paper's, "
                                    "not rechecked here" if args.profile == "paper"
                                    and not args.parameters else
                                    "research only; parameters have no claimed security level"),
                "parameters": parameters.to_dict(),
                "randomness": "deterministic TEST seed" if args.seed is not None else "OS CSPRNG",
                "environment": {"python": platform.python_version(), "platform": platform.platform(),
                                "machine": platform.machine()},
                "measurement_scope": "local serial execution; no transport or transcript delivery; no warmup",
                "runs": runs,
            }
        output = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(output)
        sys.stdout.write(output)
    except (ValueError, TypeError, OSError, RuntimeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
