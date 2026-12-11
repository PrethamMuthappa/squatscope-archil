"""Run the scan on an Archil disk, one serverless exec per step.

Free plan, on purpose:

- one disk, created only when that name does not already exist
- refuse to create a disk when the account already has five
- no mounts (Archil-managed storage; nothing is mounted outside Archil)
- exec at the default size, with no network policy (both are rejected on
  Free, and a larger size counts as several calls)
- no sandboxes
- no billing or subscription calls

The package is copied onto the disk with the object API, then each step
runs as one `disk.exec` in a python image. The command starts in
/mnt/archil, where the disk is mounted. crt.sh, DNS and RDAP are reached
from that exec, which has open egress. A free sandbox would not.

Written against the archil package 0.27. A blocking exec does not take an
environment, so the report step (the only one that needs a model key) uses
a streamed exec and passes the key there. The other steps do not.
"""

import os
from pathlib import Path

from .layout import check_date

# Public image. The first exec with it waits while Archil prepares it.
BASE_IMAGE = "python:3.12-slim"
FREE_DISK_LIMIT = 5
STEPS = ("generate", "enrich", "diff", "report")

_REGION_SHORTCUTS = {
    "us-east-1": "aws-us-east-1",
    "us-west-2": "aws-us-west-2",
    "eu-west-1": "aws-eu-west-1",
}


def normalize_region(region):
    """The SDK wants values like aws-us-east-1. Accept the plain AWS region too."""
    region = (region or "").strip()
    return _REGION_SHORTCUTS.get(region, region)


def disk_name():
    name = os.environ.get("ARCHIL_DISK_NAME") or "squatscope"
    if not name or len(name) > 100:
        raise ValueError("ARCHIL_DISK_NAME is empty or too long")
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
    if any(ch not in allowed for ch in name):
        raise ValueError("ARCHIL_DISK_NAME must be letters, digits, dashes or underscores")
    return name


def open_client():
    """Configure the SDK from ARCHIL_API_KEY and ARCHIL_REGION. Does not create anything."""
    import archil

    key = os.environ.get("ARCHIL_API_KEY")
    region = normalize_region(os.environ.get("ARCHIL_REGION"))
    if not key:
        raise RuntimeError("ARCHIL_API_KEY is not set")
    if not region:
        raise RuntimeError("ARCHIL_REGION is not set")
    archil.configure(api_key=key, region=region)
    return archil


def ensure_disk(client, name=None):
    """Return the named disk. Create it only if the free-plan cap allows it."""
    name = name or disk_name()
    found = client.list_disks(name=name)
    if found:
        return found[0]
    existing = client.list_disks()
    if len(existing) >= FREE_DISK_LIMIT:
        raise RuntimeError(
            f"the free plan allows {FREE_DISK_LIMIT} disks and none is named {name!r}. "
            "Not creating another one. Set ARCHIL_DISK_NAME to a disk you already have, "
            "or delete one in the console."
        )
    # No mounts argument: Archil-managed storage, which the free plan includes.
    created = client.create_disk(name=name)
    return created.disk


def get_disk(client, name=None):
    """Look up the disk. Does not create one."""
    name = name or disk_name()
    found = client.list_disks(name=name)
    if not found:
        raise RuntimeError(f"no Archil disk named {name!r}")
    return found[0]


def package_files():
    """Python modules in this package, as (relative path, bytes)."""
    root = Path(__file__).resolve().parent
    files = []
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(root.parent).as_posix()
        files.append((rel, path.read_bytes()))
    return files


def upload_code(disk):
    """Copy the package onto the disk so the exec can import it. Not a tool call."""
    for rel, data in package_files():
        disk.put_object("_code/" + rel, data, "text/x-python")


def step_command(step, date):
    if step not in STEPS:
        raise ValueError(f"unknown step {step!r}")
    date = check_date(date)
    return (
        "PYTHONPATH=/mnt/archil/_code "
        "python3 -m squatscope.steps "
        f"{step} --date {date} --root /mnt/archil"
    )


def exec_options(step, date, env=None):
    """Arguments for disk.exec, aside from the command.

    No vcpu, memory or network fields. Setting those is rejected on the free
    plan, and a larger VM counts as more than one call.

    A streamed exec is only used when the step needs environment variables
    (the report step's model key). PATH is set explicitly because it is not
    documented whether `env` is merged with the image environment or replaces it.
    """
    step_command(step, date)  # validate
    options = {"base_image": BASE_IMAGE}
    if env:
        merged = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": "/tmp",
            "PYTHONPATH": "/mnt/archil/_code",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        merged.update(env)
        options["stream"] = True
        options["env"] = merged
    return options


def exec_step(disk, step, date, env=None):
    """Run one step. Counts as one serverless tool call."""
    command = step_command(step, date)
    options = exec_options(step, date, env=env)
    if options.get("stream"):
        proc = disk.exec(command, **options)
        return proc.wait()
    return disk.exec(command, **options)


def run_steps(disk, steps, date, report_env=None):
    """Upload the code, then one exec per step. Stops on the first failure."""
    upload_code(disk)
    outputs = []
    for step in steps:
        env = None
        if step == "report":
            if not report_env:
                outputs.append({"step": step, "skipped": "no model configured"})
                continue
            env = report_env
        result = exec_step(disk, step, date, env=env)
        code = result.exit_code
        status = getattr(result, "status", None)
        outputs.append({
            "step": step,
            "exit_code": code,
            "stdout": result.stdout,
            "stderr": result.stderr,
        })
        # A streamed exec that hits the five-minute cap comes back with no
        # exit code, or with status timed_out / failed / error.
        if code is None or status in ("timed_out", "failed", "error"):
            raise RuntimeError(
                f"{step} failed (exit {code}, status {status}). "
                "the step likely hit the five-minute exec limit"
            )
        if code != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise RuntimeError(f"{step} failed (exit {code})\n{detail}")
    return outputs
