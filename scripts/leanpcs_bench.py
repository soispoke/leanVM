#!/usr/bin/env python3
"""leanPCS records P-25 and S-5 on Tom Wambsgans' PCS-openings-aggregation: untimed preparation, timed fresh proofs.

`prepare` fetches the public upstream commit, applies the sha256-pinned patches from bench-leanpcs/ (checking the git tree after
each one), builds the record's prover, writes its index and verifies one proof natively. None of it is timed.
`benchmark_site.py run-desktop` then calls `measure`: one fresh process per sample, at 16 threads and at every CPU the runner gives
this job, each proof's sha256 checked against the pinned record proof.
"""

import argparse
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "bench-leanpcs"
UPSTREAM = "https://github.com/TomWambsgans/PCS-openings-aggregation"
UPSTREAM_COMMIT = "2607d408465fac28a75eb0fcfa9c5c331b0b41c6"
UPSTREAM_TREE = "f1e4637ab02d6d8909a50f13501781c021684c9b"
# (file in bench-leanpcs/, sha256 of the uncompressed diff, git tree after applying it)
PATCHES = (
    # The six leanPCS-lane commits 2607d408..3fe2cbd2 (lane Q/T prover changes) as one diff.
    ("base-2607d408-3fe2cbd2.diff.gz", "3994681906d0a3a9e0ed375b23d0102c624887fe9588dfd9491b4889255fb994",
     "751f64de42be9d67cb298495545dc765b91bdab4"),
    # leanpcs-S-5 package patch.diff (P-25 is contained byte-identically; adds the s_* crates and vendored S data).
    ("leanpcs-S-5.diff.gz", "0e1c5f1ee378a63d6b4c9b141fb3a4293304048e34b627b6ca673b701e862ccf",
     "34acfeda90feb4808de5e64413024b98eaff263d"),
    # MAP_POPULATE only on Linux in s_rec's prog.flat mmap (no change to the Linux binary's behaviour or proof bytes).
    ("macos-mmap-flags.diff", "f6261ca1a277c3b6a7601785ff5b3762ce68947ba3c252d2e335c77dbc66fe74",
     "e3300712d4c3074c6bf403d801d953769bac2b5a"),
)
S_ROOT = "9d5c9998fccb35c5ac86e1de78aadcc5c808c933866d55cd4e01c16b00ec33b4"
HEX64 = re.compile(r"[0-9a-f]{64}")
FIXED_THREADS = 16
ALL = "allcpus"
CASES = {
    "leanpcs-p25": {
        "title": "leanPCS P-25",
        "workload": ("Prove-only P membership opening (quotient prove_membership with a prebuilt index), "
                     f"PCS-openings-aggregation {UPSTREAM_COMMIT[:8]} + leanPCS patches"),
        "build": ["-p", "quotient", "--example", "prove_membership"],
        "binary": "examples/prove_membership",
        "proof_sha256": "2c98fd56bae9a17a45bed835fffd4ed5f5f3cbeef6314d1c74b5de871d8b5286",
        "proof_bytes": 854368,
        "index_sha256": "344cb7e4178e49ffb36c99fb279011b42c7ba5bbbffadf06811541731cfe97f6",
        "env": {},
        "required": (r"^whole-coset fallbacks +: 0$",),
        "check_required": (r"^verified +: yes$",),
        "phases": {"setup": r"^setup \(circuit, index committed\) *: *([0-9.]+) s$",
                   "prover": r"^prover \(witness \.\. openings\) *: *([0-9.]+) s$",
                   "in_process_total": r"^in-process total \(to file written\): *([0-9.]+) s$"},
    },
    "leanpcs-s5": {
        "title": "leanPCS S-5",
        "workload": ("Prove-only S outer proof for the fixed S instance (s_real with the pinned index root), "
                     f"PCS-openings-aggregation {UPSTREAM_COMMIT[:8]} + leanPCS patches"),
        "build": ["-p", "s_real"],
        "binary": "s_real",
        "proof_sha256": "7a5ef6439feb05cdfae8b64159950a6269e7120d781f4f3f6418d59c475209bd",
        "proof_bytes": 824768,
        "env": {"LANE_Q_LIGERO_BYTES": "4294967296"},
        "required": (r"^whole-coset fallbacks +: 0$",
                     r"^proof digest +: 32e75ec5d30105a8c82b03d65c5cb236c8e2fda25a82c14d38bc6c30f61818f3$",
                     r"^inner digest +: c245cc34b2fc05d6bfbf202b687e4e894b41a63b154e69c98592ef18041366d8$"),
        "check_required": (r"^inner verified: yes\b", r"^outer verified: yes\b"),
        "phases": {"inner_wall": r"^TIMES .*\binner_wall=([0-9.]+)", "outer_prove": r"^TIMES .*\bouter_prove=([0-9.]+)",
                   "total_to_file": r"^TIMES .*\btotal_to_file=([0-9.]+)"},
    },
}
BENCHMARKS = tuple(sorted(CASES))
SOURCE_PATH = "scripts/leanpcs_bench.py"
MEMORY_METHOD = ("Maximum Linux RSS high-water mark of the fresh prove process across independent rounds (os.wait4 "
                 "ru_maxrss, KiB converted to bytes). Excludes the untimed build, index writing and native check run.")
VERIFICATION_METHOD = ("sha256 of every timed proof file equals the pinned record proof; one untimed --check run on the same "
                       "runner, binary and index verified that proof natively before timing")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def log(message):
    print(f"leanpcs: {message}", file=sys.stderr, flush=True)


def mismatch(message):
    """A wrong patch, index or proof hash is never a soft failure: annotate the run and stop."""
    print(f"::error title=leanPCS sha256 mismatch::{message}", flush=True)
    raise ValueError(message)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def result_names(benchmark):
    return [f"{benchmark}-{FIXED_THREADS}thread", f"{benchmark}-{ALL}"]


def available_cpus():
    return len(os.sched_getaffinity(0))


def thread_label(name, count):
    if name.endswith(ALL):
        return f"{count} threads (every CPU of the runner)"
    return f"{count} threads"


def run(command, cwd, env=None, timeout=3600):
    log("$ " + " ".join(str(part) for part in command))
    completed = subprocess.run([str(part) for part in command], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
    sys.stderr.write(completed.stdout)
    require(completed.returncode == 0, f"command failed with exit code {completed.returncode}: {command[0]}")
    return completed.stdout


def git(source, *arguments, timeout=1800):
    return run(["git", "-c", "credential.helper=", "-c", "core.autocrlf=false", *arguments], source, timeout=timeout).strip()


def need(output, patterns, what):
    for pattern in patterns:
        require(re.search(pattern, output, re.MULTILINE), f"{what}: missing expected output line /{pattern}/")


def expect_sha(path, expected, what):
    actual = sha256_file(path)
    if actual != expected:
        mismatch(f"{what} SHA256 MISMATCH: {path} is {actual}, expected {expected}")
    return actual


def cargo_env(work):
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"), CARGO_TERM_COLOR="never")
    env.setdefault("RUSTFLAGS", "-C target-cpu=native")
    return env


def prover_env(threads, case):
    return dict(os.environ, LEANVM_NUM_THREADS=str(threads), **case["env"])


def prove_command(benchmark, work, proof):
    binary = work / "bin" / Path(CASES[benchmark]["binary"]).name
    if benchmark == "leanpcs-p25":
        return [binary, proof, "--index", work / "index" / "index.bin"]
    instance = work / "src" / "crates" / "s_real" / "data" / "s_vector_valid.txt"
    return [binary, proof, "--index", work / "index", "--instance", instance, "--root", S_ROOT]


def prepare(benchmark, work):
    """Fetch, verify, patch, build, index and natively check one record. Untimed; raises on any mismatch."""
    require(benchmark in CASES, f"unknown leanPCS benchmark {benchmark}")
    case = CASES[benchmark]
    work = Path(work).resolve()
    require(not work.exists() or not any(work.iterdir()), f"work directory {work} must be new or empty")
    source = work / "src"
    source.mkdir(parents=True)
    git(source, "init", "-q", ".")
    git(source, "fetch", "-q", "--depth", "1", UPSTREAM, UPSTREAM_COMMIT)
    git(source, "checkout", "-q", "--detach", "FETCH_HEAD")
    require(git(source, "rev-parse", "HEAD") == UPSTREAM_COMMIT, "upstream commit mismatch")
    require(git(source, "rev-parse", "HEAD^{tree}") == UPSTREAM_TREE, "upstream tree mismatch")
    patches = work / "patches"
    patches.mkdir()
    for name, expected, tree in PATCHES:
        raw = (DATA / name).read_bytes()
        if name.endswith(".gz"):
            raw = gzip.decompress(raw)
        actual = hashlib.sha256(raw).hexdigest()
        if actual != expected:
            mismatch(f"PATCH SHA256 MISMATCH: {name} is {actual}, expected {expected}")
        target = patches / name.removesuffix(".gz")
        target.write_bytes(raw)
        git(source, "apply", "--binary", "--whitespace=nowarn", target)
        git(source, "add", "-A")
        require(git(source, "write-tree") == tree, f"tree after {name} does not match the pinned tree {tree}")
        log(f"applied {name} (sha256 {expected}), tree {tree}")
    env = cargo_env(work)
    log(run(["rustc", "-vV"], source, env).strip().replace("\n", "; "))
    run(["cargo", "build", "--release", "--locked", *case["build"]], source, env, timeout=5400)
    (work / "bin").mkdir()
    binary = work / "bin" / Path(case["binary"]).name
    shutil.copy2(work / "target" / "release" / case["binary"], binary)
    index = work / "index"
    if benchmark == "leanpcs-p25":
        index.mkdir()
        run([binary, "--write-index", index / "index.bin"], work, prover_env(FIXED_THREADS, case))
        expect_sha(index / "index.bin", case["index_sha256"], "P INDEX")
    else:
        reference = work / "ref"
        unpacked = run(["bash", source / "crates" / "s_real" / "data" / "unpack.sh", reference], work)
        require(len(re.findall(r": OK$", unpacked, re.MULTILINE)) == 5, "unpack.sh did not verify its 5 files")
        output = run([binary, "--write-index", index, "--bdd", reference / "real", "--ref", reference], work,
                     prover_env(FIXED_THREADS, case))
        need(output, (rf"^PINNED_ROOT {S_ROOT}$",), "S index")
    proof = work / "check.proof"
    command = prove_command(benchmark, work, proof) + ["--check"]
    output = run(command, work, prover_env(FIXED_THREADS, case), timeout=1800)
    need(output, case["required"] + case["check_required"], f"{benchmark} --check")
    expect_sha(proof, case["proof_sha256"], f"{benchmark} CHECK PROOF")
    proof.unlink()
    shutil.rmtree(work / "target")  # Keeps only the binary, index and sources; the build is ~GBs.
    manifest = {"benchmark": benchmark, "upstream": UPSTREAM, "upstream_commit": UPSTREAM_COMMIT,
                "tree": PATCHES[-1][2], "binary_sha256": sha256_file(binary), "proof_sha256": case["proof_sha256"]}
    (work / "prepared.json").write_text(json.dumps(manifest, indent=2) + "\n")
    log(f"prepared {benchmark} in {work}")
    return manifest


def prepared(benchmark, work):
    work = Path(work).resolve()
    manifest = json.loads((work / "prepared.json").read_text())
    require(manifest.get("benchmark") == benchmark and manifest.get("tree") == PATCHES[-1][2]
            and manifest.get("proof_sha256") == CASES[benchmark]["proof_sha256"], "work directory prepared for another case")
    binary = work / "bin" / Path(CASES[benchmark]["binary"]).name
    require(sha256_file(binary) == manifest["binary_sha256"], "prepared binary changed since preparation")
    return work


def prove_once(benchmark, work, threads):
    """One fresh prove process: wall seconds (perf_counter), peak RSS bytes, proof bytes/sha, phase seconds."""
    case = CASES[benchmark]
    proof = work / "timed.proof"
    proof.unlink(missing_ok=True)
    command = [str(part) for part in prove_command(benchmark, work, proof)]
    with open(work / "timed.out", "w+") as output:
        start = time.perf_counter()
        process = subprocess.Popen(command, cwd=work, env=prover_env(threads, case), stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.STDOUT)
        _, status, usage = os.wait4(process.pid, 0)
        elapsed = time.perf_counter() - start
        process.returncode = os.waitstatus_to_exitcode(status)
        output.seek(0)
        text = output.read()
    if process.returncode != 0:
        sys.stderr.write(text)
        raise ValueError(f"{benchmark} at {threads} threads exited with {process.returncode}")
    need(text, case["required"], f"{benchmark} at {threads} threads")
    size = proof.stat().st_size
    actual = sha256_file(proof)
    if actual != case["proof_sha256"]:
        sys.stderr.write(text)
        mismatch(f"PROOF SHA256 MISMATCH: {benchmark} at {threads} threads produced {actual}, "
                 f"expected {case['proof_sha256']}")
    phases = {}
    for name, pattern in case["phases"].items():
        found = re.findall(pattern, text, re.MULTILINE)
        require(found, f"{benchmark}: no {name} in the program output")
        phases[name] = float(found[-1])
    proof.unlink()
    return {"latency": {"value": round(elapsed * 1e9), "lower_value": round(elapsed * 1e9),
                        "upper_value": round(elapsed * 1e9)},
            "proof-size": {"value": size}, "proof-sha256": {"value": actual}, "threads": {"value": threads},
            "peak-memory": {"value": usage.ru_maxrss * 1024}, "phase-seconds": phases}


def measure(benchmark, work, rounds, now):
    """`rounds` samples per thread count, interleaved (16, all, 16, all, ...); every sample is a fresh process."""
    work = prepared(benchmark, work)
    counts = [FIXED_THREADS, available_cpus()]
    samples = []
    for number in range(1, rounds + 1):
        results = {}
        for name, threads in zip(result_names(benchmark), counts):
            results[name] = prove_once(benchmark, work, threads)
            seconds = results[name]["latency"]["value"] / 1e9
            log(f"round {number} {name}: {seconds:.3f} s, peak {results[name]['peak-memory']['value'] / 2**30:.2f} GiB, "
                f"phases {results[name]['phase-seconds']}, proof sha256 {results[name]['proof-sha256']['value']}")
        validate_results(results, benchmark, counts)
        samples.append({"round": number, "measured_at": now(), "exit_code": 0, "threads": counts, "results": results})
    return counts, samples


def thread_counts(counts, machine):
    require(isinstance(counts, list) and len(counts) == 2 and all(type(count) is int for count in counts),
            "invalid leanPCS thread counts")
    require(counts[0] == FIXED_THREADS and 0 < counts[1] <= min(machine["logical_cpus"], 1024),
            "leanPCS thread counts must be 16 and the runner's available CPUs")
    return counts


def positive(value):
    require(type(value) in (int, float) and math.isfinite(value) and value > 0, "invalid positive measurement")
    return value


def validate_results(results, benchmark, counts):
    case = CASES[benchmark]
    require(isinstance(results, dict) and set(results) == set(result_names(benchmark)), "unexpected leanPCS result names")
    for name, threads in zip(result_names(benchmark), counts):
        metrics = results[name]
        require(isinstance(metrics, dict) and set(metrics) == {"latency", "proof-size", "proof-sha256", "threads",
                                                                "peak-memory", "phase-seconds"}, "invalid leanPCS metrics")
        latency = metrics["latency"]
        positive(latency["value"])
        require(latency["value"] == latency["lower_value"] == latency["upper_value"], "round is not one timing sample")
        if metrics["proof-sha256"]["value"] != case["proof_sha256"]:
            mismatch(f"PROOF SHA256 MISMATCH in {name}")
        require(metrics["proof-size"]["value"] == case["proof_bytes"], f"proof size mismatch in {name}")
        require(metrics["threads"]["value"] == threads, "measured thread count mismatch")
        peak = metrics["peak-memory"]["value"]
        require(type(peak) is int and 0 < peak <= 2 ** 53 - 1, "invalid peak memory")
        phases = metrics["phase-seconds"]
        require(isinstance(phases, dict) and set(phases) == set(case["phases"]), "missing leanPCS phase timings")
        for value in phases.values():
            positive(value)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    preparation = commands.add_parser("prepare", help="Fetch, verify, patch, build, index and check one record (untimed)")
    preparation.add_argument("--benchmark", choices=BENCHMARKS, required=True)
    preparation.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    try:
        prepare(args.benchmark, args.work)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"leanpcs-bench: {error}\n")


if __name__ == "__main__":
    main()
