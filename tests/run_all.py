"""Run every SecureVault test suite and print a summary.

    python tests/run_all.py

Each suite starts its own copy of the vault in a temporary folder, so your real data is never touched.
Needs the packages in requirements.txt. Written for Linux, macOS or WSL: on Windows, Microsoft Defender may
remove the EICAR test file that the upload tests create.
"""
import os
import subprocess  # nosec B404 - runs the test suites with this same Python
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SUITES = sorted(f for f in os.listdir(HERE) if f.startswith("t_") and f.endswith(".py"))


def main():
    total_pass = total_fail = 0
    broken = []
    start = time.time()
    for name in SUITES:
        t0 = time.time()
        p = subprocess.run([sys.executable, name], cwd=HERE, capture_output=True, text=True, timeout=900)  # nosec B603 - fixed file names, no shell
        out = p.stdout + p.stderr
        passed = sum(1 for line in out.splitlines() if line.startswith("PASS"))
        failed = [line for line in out.splitlines() if line.startswith("FAIL")]
        crashed = p.returncode != 0 or "Traceback" in out
        total_pass += passed
        total_fail += len(failed)
        status = "ok" if not failed and not crashed else "PROBLEM"
        print(f"{name:20} {passed:4} passed  {len(failed):3} failed  {time.time() - t0:5.1f}s  {status}")
        for line in failed:
            print("    " + line)
        if crashed:
            broken.append(name)
            print("    " + "\n    ".join(out.strip().splitlines()[-8:]))
    print(f"\n{total_pass} checks passed, {total_fail} failed, in {time.time() - start:.0f}s")
    if total_fail or broken:
        sys.exit(1)


if __name__ == "__main__":
    main()
