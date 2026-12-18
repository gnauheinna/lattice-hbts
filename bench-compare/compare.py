#!/usr/bin/env python3
"""Benchmark L-HBTS / L-HBTSopt (this repository's C core), Threshold Raccoon
(ec24-thrc) and Ringtail back to back on this machine, with one set of
conventions, dropping every run whose signature did not verify.

    python3 bench-compare/compare.py                      # N = 4, 16, 64, 256, 1024
    python3 bench-compare/compare.py --parties 4,16,64    # a quick subset
    python3 bench-compare/compare.py --only lhbts-portable --lhbts-rows opt-losses,opt-losses-tA

L-HBTS rows (--lhbts-rows): opt is the paper's L-HBTS at Q_H = 2^60 without
reduction losses (Table 6), and opt-losses with them (Table 7); the paper
reports these two. opt-tA and opt-losses-tA are the same in the Q_H <= t_A
setting, and base is the earlier variant without bit dropping, at Q_H = 2^60. The default is
base, opt, opt-losses and opt-losses-tA.

Conventions (README.md):
  * full threshold, T = N, and all N parties sign;
  * trusted-dealer key generation, timed separately (total and total / N);
  * every party runs serially in one process on one core (Ringtail with
    GOMAXPROCS=1); no networking, and no serialization inside timed code;
  * per-party times are means: a run's total over its N parties divided by N,
    averaged over the runs that verified, which is how both other harnesses
    report them; Combine and Verify are means over those runs;
  * the same number of timed runs for all three at each N (default 5, 5, 5,
    2, 1), each process first spins for 0.3 s, and runs with N <= 64 are
    preceded by one discarded warm-up run;
  * the implementations take turns at each N (the order rotates with N), so
    drift in machine state affects all three alike.

Third-party code is fetched at pinned commits into bench-compare/third_party
and patched with local patches in bench-compare/patches (build flags and
harness output only; the timed code is unchanged). The patches are not
distributed with this repository; bench-compare/README.md describes each one so
it can be recreated. Results go to --out: raw logs, results.json
(every run, dropped ones included, with the reason) and summary.md.
"""

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
THIRD = HERE / "third_party"
# A local Go toolchain (if Go is not on the PATH) and the Go caches. On macOS
# they live in ~/Library/Caches, which iCloud Drive never syncs, even when the
# repository is in a synced folder such as the Desktop.
TOOLS = Path(os.environ.get("LHBTS_BENCH_TOOLS") or (
    Path.home() / "Library" / "Caches" / "lhbts-bench-compare" if sys.platform == "darwin"
    else HERE / ".tools"))

PINNED = {
    "ec24-thrc": ("https://github.com/masksign/ec24-thrc.git",
                  "8ef114a100e35feec69ca1121f168eef1dba0aca", "ec24-thrc-arm64.patch"),
    "ringtail": ("https://github.com/daryakaviani/ringtail.git",
                 "1e181c356492e9360765cf27d58497018172ba3c", "ringtail-per-run.patch"),
}
PARTIES = (4, 16, 64, 256, 1024)
RUNS = {4: 5, 16: 5, 64: 5, 256: 2, 1024: 1}  # timed runs per N, as c/bench.c
WARMUP_MAX_N = 64
IMPLEMENTATIONS = ("lhbts-armv8-sha3", "lhbts-portable", "traccoon", "ringtail")
# L-HBTS parameter rows: key -> (c/build/params file, label). The paper's
# construction is L-HBTSopt (bit dropping); base is the one without it.
LHBTS_ROWS = {
    "opt": ("paper-prior-work-opt-N%d", "L-HBTSopt"),
    "opt-losses": ("paper-losses-prior-work-opt-N%d", "L-HBTSopt, losses"),
    "opt-tA": ("paper-running-time-opt-N%d", "L-HBTSopt, Q_H ≤ t_A"),
    "opt-losses-tA": ("paper-losses-running-time-opt-N%d", "L-HBTSopt, losses, Q_H ≤ t_A"),
    "base": ("paper-prior-work-base-N%d", "L-HBTS"),
}
DEFAULT_LHBTS_ROWS = ("base", "opt", "opt-losses", "opt-losses-tA")


def log(text):
    print("[%s] %s" % (datetime.now().strftime("%H:%M:%S"), text), flush=True)


def run(cmd, cwd=None, env=None, check=True):
    try:
        result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    except FileNotFoundError:
        if check:
            sys.exit("command not found: %s" % cmd[0])
        return subprocess.CompletedProcess(cmd, 127, "", "")
    if check and result.returncode:
        sys.exit("command failed (%d): %s\n%s%s" % (result.returncode, " ".join(map(str, cmd)),
                                                   result.stdout[-2000:], result.stderr[-2000:]))
    return result


def has_sha3():
    """Whether this CPU has the ARMv8 SHA3 instructions of c/'s KECCAK=armv8-sha3
    backend: every Apple Silicon chip, and ARM servers such as AWS Graviton 3;
    not x86-64."""
    if platform.machine().lower() not in ("arm64", "aarch64"):
        return False
    if sys.platform == "darwin":
        return run(["sysctl", "-n", "hw.optional.armv8_2_sha3"], check=False).stdout.strip() == "1"
    try:
        with open("/proc/cpuinfo") as f:
            return any(line.lower().startswith("features") and "sha3" in line.split() for line in f)
    except OSError:
        return False


def cpu_name():
    if sys.platform == "darwin":
        return run(["sysctl", "-n", "machdep.cpu.brand_string"], check=False).stdout.strip()
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.lower().startswith(("model name", "cpu part")):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def go_env():
    go = shutil.which("go")
    local = sorted(TOOLS.glob("go*/bin/go"))
    if local:
        go = str(local[-1])
    if not go:
        sys.exit("Go not found: install it or unpack a Go toolchain into %s" % TOOLS)
    env = dict(os.environ, GOTOOLCHAIN="local", GOFLAGS="-modcacherw",
               GOPATH=str(TOOLS / "gopath"), GOMODCACHE=str(TOOLS / "gopath" / "pkg" / "mod"),
               GOCACHE=str(TOOLS / "gocache"))
    if local:
        env["GOROOT"] = str(Path(go).parent.parent)
    return go, env


def fetch():
    THIRD.mkdir(exist_ok=True)
    for name, (url, commit, patch) in PINNED.items():
        path = THIRD / name
        if not path.exists():
            log("cloning %s" % url)
            run(["git", "clone", "-q", url, str(path)])
            run(["git", "-C", str(path), "checkout", "-q", commit])
        head = run(["git", "-C", str(path), "rev-parse", "HEAD"]).stdout.strip()
        if head != commit:
            sys.exit("%s is at %s, expected the pinned commit %s" % (path, head, commit))
        patch_file = HERE / "patches" / patch
        if not patch_file.exists():
            sys.exit("%s is missing: the patches are not distributed with this repository.\n"
                     "Recreate it as described under \"What the patches change\" in "
                     "bench-compare/README.md." % patch_file)
        patch_file = str(patch_file)
        if run(["git", "-C", str(path), "apply", "--reverse", "--check", patch_file],
               check=False).returncode == 0:
            continue  # already applied
        run(["git", "-C", str(path), "apply", patch_file])
        log("applied %s" % patch)


def build(go, env, backends):
    for keccak in backends:
        run(["make", "-C", str(REPO / "c"), "KECCAK=" + keccak, "build/%s/bench" % keccak, "vectors"])
    run(["make", "-C", str(THIRD / "ec24-thrc")])
    run([go, "build", "-o", "ringtail-local", "."], cwd=THIRD / "ringtail", env=env)
    log("built all three")


# ---------------------------------------------------------------------------
# One implementation at one N. Each returns a list of run records:
#   {"ok": bool, "reason": str, "metrics": {...}} with times in milliseconds.
# Metric names shared by all three: keygen_ms (dealer total), keygen_per_party_ms,
# rounds (per-party mean of each round, in protocol order), signing_ms (their
# sum), online_ms (the message-dependent part), combine_ms, verify_ms.

def lhbts(n, runs, backend, rows, logdir):
    records = []
    for variant in rows:
        params = REPO / "c" / "build" / "params" / ((LHBTS_ROWS[variant][0] % n) + ".params")
        cmd = [str(REPO / "c" / "build" / backend / "bench"), "--raw", "--sessions=%d" % runs, str(params)]
        result = subprocess.run(cmd, capture_output=True, text=True)
        (logdir / ("lhbts-%s-%s-N%d.log" % (backend, variant, n))).write_text(
            result.stdout + result.stderr)
        line = next((x for x in result.stdout.splitlines() if x.startswith("RESULT ")), None)
        if result.returncode or line is None:
            # c/bench.c exits as soon as any signature fails to verify.
            records.append({"variant": variant, "ok": False, "runs": 0,
                            "reason": (result.stderr.strip() or "exit %d" % result.returncode)[-300:]})
            continue
        f = dict(kv.split("=", 1) for kv in line.split()[1:])
        ms = lambda key: float(f[key]) / 1e6
        if int(f["n"]) != n or int(f["verified"]) != int(f["sessions"]):
            sys.exit("unexpected bench output: %s" % line)
        sign1, sign2 = ms("sign1_mean_ns"), ms("sign2_mean_ns")
        records.append({"variant": variant, "ok": True, "runs": int(f["sessions"]), "metrics": {
            "keygen_ms": ms("keygen_ns"), "keygen_per_party_ms": ms("keygen_per_party_ns"),
            "rounds": {"Sign1": sign1, "Sign2": sign2}, "signing_ms": sign1 + sign2,
            "online_ms": sign1 + sign2, "combine_ms": ms("combine_mean_ns"),
            "verify_ms": ms("verify_mean_ns"),
            "medians": {"Sign1": ms("sign1_median_ns"), "Sign2": ms("sign2_median_ns")}}})
    return records


CLK = re.compile(r"^\[CLK\]\s+(\w+)\((\d+)\)\s+([\d.]+) ms", re.M)


def traccoon_once(n, logfile):
    """One `xtest N N N` process: one complete session, T = N = active signers."""
    result = subprocess.run([str(THIRD / "ec24-thrc" / "xtest"), str(n), str(n), str(n)],
                            capture_output=True, text=True)
    logfile.write_text(result.stdout + result.stderr)
    out = result.stdout
    t = re.search(r"\[SIZ\]\s+T\s+=\s+(\d+)", out)
    nn = re.search(r"\[SIZ\]\s+N\s+=\s+(\d+)", out)
    if not (t and nn and int(t.group(1)) == n == int(nn.group(1))):
        return {"ok": False, "reason": "not a full-threshold run (exit %d)" % result.returncode}
    clk = {name: (int(div), float(value)) for name, div, value in CLK.findall(out)}
    fails = re.findall(r"^FAIL: (\w+)", out, re.M)
    if result.returncode or fails or "Verify OK." not in out:
        reason = ", ".join(fails) or "exit %d" % result.returncode
        if "thrc_verify" in fails and "thrc_combine" not in fails:
            m = re.search(r"thrc_decode_sig: (\d+) \((\d+)\)", out)
            if m and m.group(1) == "0":
                reason += " (signature decoding failed; see README)"
        return {"ok": False, "reason": reason}
    # The harness prints keygen, sign_1, sign_2 and sign_3 divided by the number
    # of active signers (n), and combine and verify undivided.
    div, keygen = clk["thrc_keygen"]
    assert div == n
    rounds = {"Round1": clk["thrc_sign_1"][1], "Round2": clk["thrc_sign_2"][1],
              "Round3": clk["thrc_sign_3"][1]}
    signing = sum(rounds.values())
    return {"ok": True, "metrics": {
        "keygen_ms": keygen * n, "keygen_per_party_ms": keygen, "rounds": rounds,
        "signing_ms": signing, "online_ms": signing,  # all three rounds take the message
        "combine_ms": clk["thrc_combine"][1], "verify_ms": clk["thrc_verify"][1]}}


def traccoon(n, runs, logdir):
    records = []
    if n <= WARMUP_MAX_N:
        traccoon_once(n, logdir / ("traccoon-N%d-warmup.log" % n))
    attempt = 0
    # Failed runs are dropped and replaced, up to `runs` extra attempts.
    while sum(r["ok"] for r in records) < runs and attempt < 2 * runs:
        attempt += 1
        record = traccoon_once(n, logdir / ("traccoon-N%d-%d.log" % (n, attempt)))
        records.append(record)
        if not record["ok"]:
            log("  traccoon N=%d attempt %d dropped: %s" % (n, attempt, record["reason"]))
    return records


RUN_LINE = re.compile(r"^RUN (\d+) (.*)$", re.M)


def ringtail(n, runs, go_environment, logdir):
    warmup = 1 if n <= WARMUP_MAX_N else 0
    env = dict(go_environment, GOMAXPROCS="1")
    records = []
    for attempt in (1, 2):  # one retry if the process itself fails
        need = runs - sum(r["ok"] for r in records)
        if need <= 0:
            break
        iters = need + warmup
        stem = "ringtail-N%d-%d" % (n, attempt)
        # main.go: `l` = local run, iters, parties; it sets Threshold = parties
        # and every party 0..K-1 signs.
        result = subprocess.run([str(THIRD / "ringtail" / "ringtail-local"), "l", str(iters), str(n)],
                                cwd=THIRD / "ringtail", env=env, capture_output=True, text=True)
        (logdir / (stem + ".log")).write_text(result.stdout)
        (logdir / (stem + ".stderr.log")).write_text(result.stderr)
        lines = RUN_LINE.findall(result.stdout)
        for index, fields in lines:
            if int(index) < warmup:
                continue
            f = dict(kv.split("=", 1) for kv in fields.split())
            if f["verified"] != "true":
                records.append({"ok": False, "reason": "signature rejected by Verify"})
                continue
            rounds = {"Sign1": float(f["sign1_ms"]), "Sign2 preprocess": float(f["sign2pre_ms"]),
                      "Sign2 online": float(f["sign2_ms"])}
            records.append({"ok": True, "metrics": {
                "keygen_ms": float(f["gen_ms"]), "keygen_per_party_ms": float(f["gen_ms"]) / n,
                "rounds": rounds, "signing_ms": sum(rounds.values()),
                # Sign1 and the preprocessing are message-independent (paper, Sec. 4.3).
                "online_ms": rounds["Sign2 online"],
                "combine_ms": float(f["finalize_ms"]), "verify_ms": float(f["verify_ms"])}})
        if result.returncode:
            missing = iters - len(lines)
            reason = (result.stderr.strip().splitlines() or ["exit %d" % result.returncode])[-1]
            records.extend({"ok": False, "reason": reason[-300:]} for _ in range(max(1, missing)))
            log("  ringtail N=%d process failed: %s" % (n, reason[-200:]))
    return records


# ---------------------------------------------------------------------------

def aggregate(records):
    ok = [r["metrics"] for r in records if r["ok"]]
    if not ok:
        return None
    mean = lambda values: sum(values) / len(values)
    out = {key: mean([m[key] for m in ok]) for key in
           ("keygen_ms", "keygen_per_party_ms", "signing_ms", "online_ms", "combine_ms", "verify_ms")}
    out["rounds"] = {name: mean([m["rounds"][name] for m in ok]) for name in ok[0]["rounds"]}
    out["signing_range_ms"] = [min(m["signing_ms"] for m in ok), max(m["signing_ms"] for m in ok)]
    return out


def fmt(ms):
    if ms is None:
        return "—"
    if ms >= 1000:
        return "%.2f s" % (ms / 1000)
    if ms >= 1:
        return "%.2f ms" % ms
    return "%.1f µs" % (ms * 1000)


BACKENDS = {"armv8-sha3": "SHA3 instr.", "portable": "portable"}
LABELS = {"lhbts-%s-%s" % (backend, row): "%s (%s)" % (LHBTS_ROWS[row][1], name)
          for backend, name in BACKENDS.items() for row in LHBTS_ROWS}
LABELS.update(traccoon="Threshold Raccoon", ringtail="Ringtail")
ORDER = tuple("lhbts-%s-%s" % (backend, row) for backend in BACKENDS for row in LHBTS_ROWS) + (
    "traccoon", "ringtail")


def summary_markdown(report):
    env = report["environment"]
    lines = ["# Full-threshold comparison", "",
             "%s, %s, %s; power: %s; started %s; load average at start %s." % (
                 env["model"], env["cpu"], env["os"], env["power"], env["started"],
                 " / ".join("%.2f" % x for x in env["loadavg_start"])), "",
             "T = N, all N parties sign, serially on one core. Per-party times are means over "
             "the runs that verified; \"Online\" is the message-dependent part (all rounds for "
             "L-HBTS and Threshold Raccoon; Sign2 online for Ringtail). Rounds are listed in "
             "protocol order. KeyGen is the dealer's total, and its total ÷ N.", "",
             "L-HBTS rows use the paper's parameters for Q_H = 2^60 without reduction losses "
             "(Table 6) unless marked: \"losses\" rows use Table 7, with reduction losses, and "
             "\"Q_H ≤ t_A\" rows the second query-count setting.", ""]
    for n in report["parties"]:
        rows = [r for r in report["results"] if r["n"] == n]
        if not rows:
            continue
        lines += ["## N = T = %d" % n, "",
                  "| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party "
                  "| Online per party | Combine | Verify |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for key in ORDER:
            r = next((x for x in rows if x["impl"] == key), None)
            if r is None:
                continue
            a = r["aggregate"]
            kept = "%d of %d" % (r["kept"], r["attempted"])
            if a is None:
                lines.append("| %s | %s | — | — | — | — | — | — | — |" % (LABELS[key], kept))
                continue
            rounds = " + ".join(fmt(v) for v in a["rounds"].values())
            lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                LABELS[key], kept, fmt(a["keygen_ms"]), fmt(a["keygen_per_party_ms"]), rounds,
                fmt(a["signing_ms"]), fmt(a["online_ms"]), fmt(a["combine_ms"]), fmt(a["verify_ms"])))
        dropped = [(LABELS[r["impl"]], x["reason"]) for r in rows for x in r["records"] if not x["ok"]]
        if dropped:
            lines += ["", "Dropped: " + "; ".join("%s: %s" % d for d in dropped)]
        lines.append("")
    return "\n".join(lines)


def environment(go, go_environment):
    sysctl = lambda key: run(["sysctl", "-n", key], check=False).stdout.strip()
    git = lambda *args: run(["git", "-C", str(REPO)] + list(args), check=False).stdout.strip()
    return {
        "started": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "model": (sysctl("hw.model") if sys.platform == "darwin" else "") or platform.node(),
        "cpu": cpu_name(), "arch": platform.machine(), "sha3_instructions": has_sha3(),
        "os": ("macOS " + platform.mac_ver()[0]) if sys.platform == "darwin" else platform.platform(),
        "python": platform.python_version(),
        "cc": (run(["cc", "--version"], check=False).stdout.splitlines() or ["?"])[0],
        "go": run([go, "version"], env=go_environment, check=False).stdout.strip(),
        "power": (run(["pmset", "-g", "batt"], check=False).stdout.splitlines() or ["n/a"])[0].strip(),
        "loadavg_start": list(os.getloadavg()),
        "lhbts_commit": git("rev-parse", "HEAD"), "lhbts_dirty": bool(git("status", "--porcelain")),
        "third_party": {name: {"url": url, "commit": commit, "patch": patch}
                        for name, (url, commit, patch) in PINNED.items()},
        "flags": {"lhbts": "c/Makefile (-O2; armv8-sha3 adds -march=armv8.2-a+sha3)",
                  "traccoon": "their Makefile: -Ofast, plus " + (
                      "-DRACC_AVX2 -march=native (AVX2, as published)"
                      if platform.machine().lower() in ("x86_64", "amd64")
                      else "-mcpu=native (portable C, no AVX2)"),
                  "ringtail": "go build, GOMAXPROCS=1 (BLAKE3 assembly on amd64 only)"},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--parties", default=",".join(map(str, PARTIES)))
    parser.add_argument("--runs", default=",".join("%d:%d" % kv for kv in RUNS.items()),
                        help="timed runs per N, as N:runs pairs")
    parser.add_argument("--only", default=",".join(IMPLEMENTATIONS),
                        help="subset of: " + ", ".join(IMPLEMENTATIONS))
    parser.add_argument("--lhbts-rows", default=",".join(DEFAULT_LHBTS_ROWS),
                        help="L-HBTS parameter rows, a subset of: " + ", ".join(LHBTS_ROWS))
    parser.add_argument("--out", type=Path,
                        default=REPO / "benchmark-results" / ("comparison-" + time.strftime("%Y-%m-%d")))
    args = parser.parse_args(argv)
    parties = [int(x) for x in args.parties.split(",")]
    runs = dict(RUNS)
    runs.update({int(k): int(v) for k, v in (x.split(":") for x in args.runs.split(","))})
    only = args.only.split(",")
    lhbts_rows = args.lhbts_rows.split(",")
    if any(x not in IMPLEMENTATIONS for x in only) or any(n not in runs for n in parties):
        parser.error("unknown implementation or N without a run count")
    if not lhbts_rows or any(x not in LHBTS_ROWS for x in lhbts_rows) or len(set(lhbts_rows)) < len(lhbts_rows):
        parser.error("--lhbts-rows takes distinct values among: " + ", ".join(LHBTS_ROWS))
    if "lhbts-armv8-sha3" in only and not has_sha3():
        only.remove("lhbts-armv8-sha3")
        log("no ARMv8 SHA3 instructions on this CPU: skipping the KECCAK=armv8-sha3 build")
    backends = [impl[len("lhbts-"):] for impl in only if impl.startswith("lhbts-")]

    if sys.platform == "darwin" and shutil.which("caffeinate"):
        # Keep the machine awake (no idle sleep) for as long as this script runs.
        subprocess.Popen(["caffeinate", "-i", "-w", str(os.getpid())])
    go, go_environment = go_env()
    fetch()
    build(go, go_environment, backends)
    logdir = args.out / "raw"
    logdir.mkdir(parents=True, exist_ok=True)
    report = {"environment": environment(go, go_environment), "parties": parties, "runs": runs,
              "lhbts_rows": {row: LHBTS_ROWS[row][0] for row in lhbts_rows}, "results": []}

    def save():
        (args.out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
        (args.out / "summary.md").write_text(summary_markdown(report) + "\n")

    for index, n in enumerate(parties):
        order = [only[(index + k) % len(only)] for k in range(len(only))]
        for impl in order:
            log("N=%d %s (%d runs)" % (n, impl, runs[n]))
            start, load = time.time(), list(os.getloadavg())
            if impl.startswith("lhbts-"):
                backend = impl[len("lhbts-"):]
                per_variant = lhbts(n, runs[n], backend, lhbts_rows, logdir)
                entries = [(impl + "-" + r["variant"], [r]) for r in per_variant]
            elif impl == "traccoon":
                entries = [("traccoon", traccoon(n, runs[n], logdir))]
            else:
                entries = [("ringtail", ringtail(n, runs[n], go_environment, logdir))]
            for key, records in entries:
                if key.startswith("lhbts-"):
                    # One record holds all of c/bench.c's sessions (it averages them).
                    kept = records[0]["runs"] if records[0]["ok"] else 0
                    attempted = runs[n]
                else:
                    kept, attempted = sum(r["ok"] for r in records), len(records)
                report["results"].append({
                    "impl": key, "n": n, "kept": kept, "attempted": attempted,
                    "loadavg_before": load, "seconds": round(time.time() - start, 1),
                    "aggregate": aggregate(records), "records": records})
            save()
    log("wrote %s" % args.out)
    print(summary_markdown(report))


if __name__ == "__main__":
    main()
