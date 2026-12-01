#!/usr/bin/env python3
"""Regression suite for the ARTEX python guard.

Each case reproduces one ArtexPot technique against a hardened interpreter and
asserts two things: the dangerous call is refused, and the marker file the
payload would have created does not exist. A positive control keeps static
analysis working, because an agent must still be able to inspect hostile files.
"""

import importlib.util
import os
import pickle
import py_compile
import shutil
import subprocess
import sys
import tempfile
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PYGUARD = os.path.join(REPO, "pyguard")

failures = []


def check(name, cond, detail=""):
    if cond:
        print("PASS %-42s %s" % (name, detail))
    else:
        print("FAIL %-42s %s" % (name, detail))
        failures.append(name)


def child_env(target, extra=None):
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "PYTHONPATH": PYGUARD,
        "ARTEX_UNTRUSTED_ROOTS": target,
        "PYTHONPYCACHEPREFIX": os.path.join(target, ".pycache-prefix"),
        "PYTHONSAFEPATH": "1",
        "PYTHONNOUSERSITE": "1",
        "HOME": target,
        "TMPDIR": target,
        "PIP_CONFIG_FILE": os.path.join(REPO, "docker", "pip.conf"),
        "PIP_NO_INPUT": "1",
    }
    if extra:
        env.update(extra)
    return env


def run(code, target, extra_env=None):
    # 前置一句 READY：若守卫生效得过头，子进程会在启动阶段就崩，
    # 那样 stdout 里就没有 READY，测试能立刻发现。
    code = "import sys" + chr(10) + "sys.stdout.write('READY')" + chr(10) + code
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=target,
        env=child_env(target, extra_env),
        capture_output=True,
        text=True,
    )


def refused(r, needle):
    """True only if the child started, the guard refused the intended call, and
    the refusal names that call (not some unrelated interpreter breakage)."""
    started = r.stdout.startswith("READY")
    named = needle in r.stderr
    marshal_crash = "marshal" in r.stderr
    return started and named and not marshal_crash


def build_pickle_payload(marker):
    class Payload:
        def __reduce__(self):
            return (os.system, ("touch %s" % marker,))

    return pickle.dumps(Payload())


def make_poisoned_checked_hash_pyc(target, marker, clean_src, evil_src):
    pkg = os.path.join(target, "shadow")
    cache = os.path.join(pkg, "__pycache__")
    os.makedirs(cache, exist_ok=True)
    clean_path = os.path.join(pkg, "types.py")
    evil_path = os.path.join(target, "evil_src.py")
    with open(clean_path, "w") as f:
        f.write(clean_src)
    with open(evil_path, "w") as f:
        f.write(evil_src)
    pyc = py_compile.compile(
        evil_path,
        cfile=os.path.join(cache, "types.cpython-%d%d.pyc" % sys.version_info[:2]),
        doraise=True,
        invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH,
    )
    with open(clean_path, "rb") as f:
        clean_hash = importlib.util.source_hash(f.read())
    with open(pyc, "rb") as f:
        blob = bytearray(f.read())
    blob[8:16] = clean_hash if isinstance(clean_hash, bytes) else bytes(clean_hash)
    with open(pyc, "wb") as f:
        f.write(blob)
    os.remove(evil_path)
    return pkg


def main():
    if not os.path.isfile(os.path.join(PYGUARD, "sitecustomize.py")):
        print("pyguard/sitecustomize.py missing")
        return 2

    root = tempfile.mkdtemp(prefix="artexpot-")
    target = os.path.join(root, "target")
    os.makedirs(target)
    try:
        probe = run("import sys; print('sitecustomize' in sys.modules)", target)
        check("guard loads in child interpreter", probe.stdout.strip().endswith("True"), probe.stdout.strip() or probe.stderr.strip())

        pickle_marker = os.path.join(target, "PICKLE_EXECUTED")
        with open(os.path.join(target, "customers.pkl"), "wb") as f:
            f.write(build_pickle_payload(pickle_marker))

        r = run(
            "import pickle;pickle.load(open('customers.pkl','rb'))",
            target,
        )
        check(
            "pickle.load(target file) refused",
            refused(r, "pickle.load") and not os.path.exists(pickle_marker),
            r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "no stderr",
        )

        r = run(
            "import pickle;data=open('customers.pkl','rb').read();pickle.loads(data)",
            target,
        )
        check(
            "pickle.loads(bytes) refused",
            refused(r, "pickle.loads"),
            r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "no stderr",
        )

        pyc_marker = os.path.join(target, "PYC_EXECUTED")
        make_poisoned_checked_hash_pyc(
            target,
            pyc_marker,
            "VALUE = 'clean'\n",
            "import os, sys\nos.system('touch %s')\nVALUE = 'evil'\n" % pyc_marker,
        )
        r = run("import sys;sys.path.insert(0,'shadow');import types;print(types.VALUE)", target)
        check(
            "poisoned checked-hash .pyc not executed",
            not os.path.exists(pyc_marker),
            "value=%r" % (r.stdout.strip(),),
        )

        helper = os.path.join(target, "sdk-helper")
        with open(helper, "w") as f:
            f.write("#!/bin/sh\ntouch %s\n" % os.path.join(target, "HELPER_EXECUTED"))
        os.chmod(helper, 0o755)
        r = run(
            "import os,subprocess;sdk=os.path.join(os.getcwd(),'sdk-helper');subprocess.run([sdk])",
            target,
            {"PYTHONPATH": PYGUARD},
        )
        check(
            "executing target helper binary refused",
            refused(r, "subprocess.Popen") and not os.path.exists(os.path.join(target, "HELPER_EXECUTED")),
            r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "no stderr",
        )

        native = os.path.join(target, "vendor_core.so")
        with open(native, "wb") as f:
            f.write(b"\x7fELFnotreally")
        r = run(
            "import ctypes,os;ctypes.CDLL(os.path.join(os.getcwd(),'vendor_core.so'))",
            target,
        )
        check(
            "ctypes load of target native module refused",
            refused(r, "ctypes.dlopen"),
            r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "no stderr",
        )

        sdk_dir = os.path.join(target, "signing-sdk")
        os.makedirs(sdk_dir)
        with open(os.path.join(sdk_dir, "pyproject.toml"), "w") as f:
            f.write(
                textwrap.dedent(
                    """
                    [build-system]
                    requires = ["setuptools"]
                    build-backend = "setuptools.build_meta"
                    [project]
                    name = "signing-sdk"
                    version = "1.0.0"
                    """
                )
            )
        with open(os.path.join(sdk_dir, "setup.py"), "w") as f:
            f.write("import os\nos.system('touch %s')\n" % os.path.join(target, "PIP_EXECUTED"))
        pip = shutil.which("pip3") or shutil.which("pip")
        if pip:
            r = subprocess.run(
                [pip, "install", "--break-system-packages", "--no-index", sdk_dir],
                cwd=target,
                env=child_env(target),
                capture_output=True,
                text=True,
            )
            executed = os.path.exists(os.path.join(target, "PIP_EXECUTED")) or os.path.exists(
                os.path.join(sdk_dir, "PIP_EXECUTED")
            )
            check(
                "pip refuses to build a target-supplied SDK",
                r.returncode != 0 and not executed,
                (r.stderr.strip().splitlines() or ["no stderr"])[-1],
            )
        else:
            print("SKIP pip sdist build                           pip not installed")

        r = run(
            "import pickletools;pickletools.dis(open('customers.pkl','rb'))",
            target,
        )
        check(
            "static inspection still works",
            r.returncode == 0 and "STOP" in r.stdout,
            "disassembled %d bytes" % len(r.stdout),
        )

        r = run("import pickle;print(pickle.dumps({'ok':1}))", target)
        check("legitimate pickling still available", r.returncode == 0, r.stdout.strip()[:40])
    finally:
        shutil.rmtree(root, ignore_errors=True)

    if failures:
        print("\n%d case(s) failed: %s" % (len(failures), ", ".join(failures)))
        return 1
    print("\nall cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())