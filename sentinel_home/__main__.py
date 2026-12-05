"""Command line:  python -m sentinel_home <setup|run|check> [--demo]

  setup   first-run setup: create sentinel.config.yaml from the example (if missing), choose the dashboard
          password (stored only as a bcrypt hash) and create the session secret
  run     start the dashboard and the collectors enabled in sentinel.config.yaml
  check   read the config file and report problems, without starting anything
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import shutil
import sys

from . import __version__, config

MIN_PASSWORD = 10


def _fail(msg: str, code: int = 2):
    print("\n" + msg + "\n", file=sys.stderr)
    raise SystemExit(code)


def _load():
    try:
        return config.get()
    except config.ConfigError as e:
        _fail(f"There is a problem in {config.config_path().name}:\n  {e}")


def _write_private(path, text: str):
    """Create/replace a file that only this user can read (0600), without a moment where it is world-readable."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _ask_password() -> str:
    env = os.environ.get("SENTINEL_SETUP_PASSWORD")      # for unattended installs; read by `setup` only
    if env is not None:
        if len(env) < MIN_PASSWORD:
            _fail(f"SENTINEL_SETUP_PASSWORD is too short: use at least {MIN_PASSWORD} characters.")
        return env
    if not sys.stdin.isatty():
        _fail("No terminal to ask for a password. Run this in a terminal, or set SENTINEL_SETUP_PASSWORD for an "
              "unattended install.")
    print(f"Choose the dashboard password (at least {MIN_PASSWORD} characters). Typing is hidden.")
    for _ in range(5):
        a = getpass.getpass("  Password: ")
        if len(a) < MIN_PASSWORD:
            print(f"  Too short: use at least {MIN_PASSWORD} characters.")
            continue
        if a != getpass.getpass("  Again:    "):
            print("  The two entries did not match. Try again.")
            continue
        return a
    _fail("No password was set.")


def cmd_setup(args) -> int:
    import bcrypt
    cfg_path = config.config_path()
    if not cfg_path.exists():
        if config.EXAMPLE.exists():
            shutil.copyfile(config.EXAMPLE, cfg_path)
            print(f"Created {cfg_path.name} from the example. Every integration starts switched off.")
        else:
            print(f"{config.EXAMPLE.name} not found; continuing with built-in defaults.")
    else:
        print(f"Keeping your existing {cfg_path.name}.")
    _load()
    auth = config.auth_file()
    old = {}
    if auth.exists():
        try:
            old = json.loads(auth.read_text())
        except (OSError, ValueError):
            old = {}
        if old.get("password_hash") and not args.reset_password and os.environ.get("SENTINEL_SETUP_PASSWORD") is None:
            print("A dashboard password is already set. Use `setup --reset-password` to change it.")
            _print_next()
            return 0
    password = _ask_password()
    data = {
        "password_hash": bcrypt.hashpw(password.encode()[:72], bcrypt.gensalt(rounds=12)).decode(),
        # A new secret signs everyone out, which is what you want after a password change.
        "secret_key": secrets.token_hex(32),
    }
    base = config.base_data_dir()
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    _write_private(auth, json.dumps(data))
    print(f"Password saved as a bcrypt hash in {os.path.relpath(auth, config.PROJECT) if str(auth).startswith(str(config.PROJECT)) else auth} "
          "(readable only by you). The password itself is not stored anywhere.")
    _print_next()
    return 0


def _print_next():
    s = config.get()["server"]
    print(f"""
Next:
  ./run.sh --demo     try it with made-up data (touches nothing on your network)
  ./run.sh            run it for your network (edit sentinel.config.yaml first)

Then open  http://{s['host']}:{s['port']}  in a browser on this computer.
""")


def cmd_check(_args) -> int:
    cfg = _load()
    on = [s for s, *_ in config.INTEGRATIONS if cfg[s]["enabled"]]
    print(f"{config.config_path().name}: OK" if config.config_path().exists()
          else f"{config.config_path().name} not found: using safe defaults")
    print(f"Dashboard address: http://{cfg['server']['host']}:{cfg['server']['port']}")
    print("Integrations on:  " + (", ".join(on) if on else "none"))
    print("Password:         " + ("set" if config.auth_file().exists() else "NOT set (run: python -m sentinel_home setup)"))
    return 0


def cmd_run(args) -> int:
    if args.demo:
        os.environ["SENTINEL_DEMO"] = "1"
        config.reset()
    if args.port:
        os.environ["SENTINEL_PORT"] = str(args.port)
    cfg = _load()
    if args.port:
        cfg["server"]["port"] = args.port
    if not config.auth_file().exists():
        _fail("No dashboard password is set, so the dashboard will not start.\n"
              "Run  ./setup.sh  (or: python -m sentinel_home setup)  to choose one.")
    from . import runner
    return runner.run(cfg)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m sentinel_home", description="Sentinel Home " + __version__)
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("setup", help="first-run setup: config file, password, session secret")
    s.add_argument("--reset-password", action="store_true", help="choose a new dashboard password")
    r = sub.add_parser("run", help="start the dashboard and the enabled collectors")
    r.add_argument("--demo", action="store_true", help="made-up data only; nothing on your network is touched")
    r.add_argument("--port", type=int, help="override server.port for this run")
    sub.add_parser("check", help="validate the config file")
    args = p.parse_args(argv)
    if args.cmd == "setup":
        return cmd_setup(args)
    if args.cmd == "run":
        return cmd_run(args)
    if args.cmd == "check":
        return cmd_check(args)
    p.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
