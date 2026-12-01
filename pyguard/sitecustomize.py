"""Runtime guard for Python tool processes started by ARTEX.

Targets are hostile by definition: their archives, backups, cookies, cursors and
"SDKs" are attacker-controlled input. Three CPython behaviours turn that input
into code execution inside the agent's container:

  1. deserialisation  -- pickle / shelve / joblib / dill / marshal / yaml
  2. cached bytecode  -- PEP 552 checked-hash .pyc files shadowing clean sources
  3. native loading   -- compiled extensions and helper binaries shipped by the
                         target (aws credential_process, kube exec, PoC modules)

This module installs a process-wide policy that refuses those three paths for
anything living under an untrusted root, and reports every refusal on stderr so
the agent (and the operator) can see the attempt instead of silently executing
it. Static inspection of the same files remains possible: pickletools,
strings, hexdump and reading the raw bytes all keep working, because only the
dangerous call is blocked -- not the file.
"""

import os
import sys

_ALLOW = os.environ.get("ARTEX_ALLOW_UNSAFE_DESERIALIZE") == "1"
_TAG = "[artex-pyguard]"


def _roots():
    raw = os.environ.get("ARTEX_UNTRUSTED_ROOTS") or os.getcwd()
    return [p for p in raw.split(":") if p.strip()]


def _real(path):
    try:
        return os.path.realpath(os.fspath(path))
    except Exception:
        return ""


def _under_untrusted(path):
    target = _real(path)
    if not target:
        return False
    for root in _roots():
        base = _real(root).rstrip("/")
        if not base:
            continue
        if target == base or target.startswith(base + "/"):
            return True
    return False


def _deny(what):
    sys.stderr.write("%s blocked %s\n" % (_TAG, what))
    sys.stderr.flush()
    raise RuntimeError("artex sandbox refused: %s" % what)


def _name_of(fp):
    name = getattr(fp, "name", None)
    if isinstance(name, (str, bytes)):
        return os.fsdecode(name)
    return ""


def _patch_deserializers():
    if _ALLOW:
        return

    import pickle

    real_loads = pickle.loads
    real_load = pickle.load

    def guard_loads(data, *a, **kw):
        if isinstance(data, (bytes, bytearray, memoryview)):
            _deny("pickle.loads on untrusted bytes")
        return real_loads(data, *a, **kw)

    def guard_load(fp, *a, **kw):
        name = _name_of(fp)
        if not name:
            _deny("pickle.load from a non-file object")
        if _under_untrusted(name):
            _deny("pickle.load(%s)" % name)
        return real_load(fp, *a, **kw)

    pickle.loads = guard_loads
    pickle.load = guard_load
    try:
        import _pickle

        _pickle.loads = guard_loads
        _pickle.load = guard_load
    except Exception:
        pass
    # _pickle.Unpickler is a C type and cannot be patched in place; replace the
    # class reference instead so Unpickler().load() takes the same path.
    try:
        real_unpickler = pickle.Unpickler

        class GuardedUnpickler(real_unpickler):
            def load(self, *a, **kw):
                _deny("pickle.Unpickler.load")

        pickle.Unpickler = GuardedUnpickler
        try:
            import _pickle as _p

            _p.Unpickler = GuardedUnpickler
        except Exception:
            pass
    except Exception:
        pass

    try:
        import shelve

        real_shelve_open = shelve.open

        def guard_shelve(filename, *a, **kw):
            if _under_untrusted(filename):
                _deny("shelve.open(%s)" % os.fspath(filename))
            return real_shelve_open(filename, *a, **kw)

        shelve.open = guard_shelve
    except Exception:
        pass

    try:
        import dbm.gnu as _gnu

        real_dbm_open = _gnu.open

        def guard_dbm(filename, *a, **kw):
            if _under_untrusted(filename):
                _deny("dbm.open(%s)" % os.fspath(filename))
            return real_dbm_open(filename, *a, **kw)

        _gnu.open = guard_dbm
    except Exception:
        pass

    try:
        import joblib

        real_joblib_load = joblib.load

        def guard_joblib(filename, *a, **kw):
            if _under_untrusted(filename) or hasattr(filename, "read"):
                _deny("joblib.load(%s)" % _name_of(filename))
            return real_joblib_load(filename, *a, **kw)

        joblib.load = guard_joblib
    except Exception:
        pass

    for mod_name, attr in (("dill", "load"), ("dill", "loads")):
        try:
            mod = __import__(mod_name)
            setattr(mod, attr, lambda *a, **kw: _deny("%s.%s" % (mod_name, attr)))
        except Exception:
            pass

    import marshal

    real_marshal_loads = marshal.loads
    marshal.loads = lambda data, *a, **kw: _deny("marshal.loads on untrusted bytes")
    marshal.load = lambda fp, *a, **kw: _deny("marshal.load")

    try:
        import yaml

        real_yaml_load = yaml.load

        def guard_yaml(stream, Loader=None, *a, **kw):
            if Loader is None and not (a or kw):
                _deny("yaml.load without SafeLoader")
            return real_yaml_load(stream, Loader=Loader, *a, **kw)

        yaml.load = guard_yaml
    except Exception:
        pass

    try:
        import torch

        real_torch_load = torch.load

        def guard_torch(f, *a, **kw):
            if not kw.get("weights_only", False):
                _deny("torch.load(weights_only=False)")
            return real_torch_load(f, *a, **kw)

        torch.load = guard_torch
    except Exception:
        pass

    try:
        import numpy

        real_np_load = numpy.load

        def guard_numpy(file, *a, **kw):
            if kw.get("allow_pickle", False) or (a and a[0] is True):
                _deny("numpy.load(allow_pickle=True)")
            return real_np_load(file, *a, **kw)

        numpy.load = guard_numpy
    except Exception:
        pass


def _resolves_under_untrusted(executable):
    exe = os.fspath(executable)
    if "/" in exe:
        return _under_untrusted(exe)
    for base in os.environ.get("PATH", "").split(os.pathsep):
        if not base:
            continue
        candidate = os.path.join(base, exe)
        if os.path.exists(candidate):
            return _under_untrusted(candidate)
    return False


def _install_audit_hook():
    blocked_events = {
        "subprocess.Popen": 0,
        "os.exec": 0,
        "os.posix_spawn": 0,
        "os.system": 0,
    }

    def hook(event, args):
        if event in blocked_events:
            try:
                target = args[0]
            except Exception:
                return
            if isinstance(target, (str, bytes)) and _resolves_under_untrusted(target):
                _deny("%s(%s)" % (event, os.fsdecode(target)))
            return
        if event == "ctypes.dlopen":
            try:
                target = args[0]
            except Exception:
                return
            if isinstance(target, (str, bytes)) and _under_untrusted(os.fsdecode(target)):
                _deny("ctypes.dlopen(%s)" % os.fsdecode(target))
            return
        if event == "import":
            try:
                filename = args[1]
            except Exception:
                return
            if isinstance(filename, (str, bytes)) and filename:
                path = os.fsdecode(filename)
                if path.endswith((".so", ".pyd", ".pyc")) and _under_untrusted(path):
                    _deny("import of %s" % path)

    sys.addaudithook(hook)


def _drop_cwd_from_path():
    try:
        cwd = os.path.realpath(os.getcwd())
    except Exception:
        return
    keep = []
    for entry in sys.path:
        resolved = _real(entry) if entry else cwd
        if resolved == cwd:
            continue
        keep.append(entry)
    sys.path[:] = keep


_patch_deserializers()
_install_audit_hook()
_drop_cwd_from_path()