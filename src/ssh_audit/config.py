"""Load collector configuration. The public tree ships an example only."""
import os
import tomllib

from ssh_audit.archive import durable_write

DEFAULT_CONFIG = "/var/lib/ssh-audit/config.toml"


def config_path():
    return os.environ.get("SSH_AUDIT_CONFIG", DEFAULT_CONFIG)


def load_config(path=None):
    cfg_path = path or config_path()
    with open(cfg_path, "rb") as fh:
        cfg = tomllib.load(fh)
    for k in ("central", "sources", "keys"):
        cfg.setdefault(k, {})
    cfg["central"].setdefault("home", os.path.dirname(os.path.abspath(cfg_path)))
    cfg["_path"] = os.path.abspath(cfg_path)
    return cfg


def path(cfg, *parts):
    return os.path.join(cfg["central"]["home"], *parts)


def known_hosts(cfg):
    p = path(cfg, "state", "known_hosts")
    lines = []
    for src in cfg["sources"].values():
        if src.get("host_key"):
            host = src["host"] if src.get("port", 22) == 22 else "[%s]:%d" % (src["host"], src["port"])
            lines.append("%s %s\n" % (host, src["host_key"]))
    durable_write(p, "".join(lines).encode())
    return p


def key_label(cfg, fp):
    return cfg["keys"].get(fp, "UNLABELED " + fp)


def signature(cfg, source, ktype):
    if ktype != "RSA":
        return ktype.lower()
    return "rsa-sha2" if cfg["sources"].get(source, {}).get("rsa_sha2_only") else "unverified"
