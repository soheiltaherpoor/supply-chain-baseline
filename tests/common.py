import os

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def path(*parts):
    return os.path.join(ROOT, *parts)


def read(*parts):
    with open(path(*parts), encoding="utf-8") as handle:
        return handle.read()


def load_yaml(*parts):
    return yaml.safe_load(read(*parts))


def pipeline():
    return load_yaml(".github", "workflows", "supply-chain.yml")


def step_index(job, needle):
    """Position of the first step whose action, name or command contains needle."""
    for i, step in enumerate(job["steps"]):
        if needle in " ".join(str(step.get(k, "")) for k in ("uses", "name", "run")):
            return i
    raise AssertionError("no step matching %r in job" % needle)
