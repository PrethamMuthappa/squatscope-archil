import os
import unittest
from types import SimpleNamespace
from unittest import mock

from squatscope.archil_run import (
    BASE_IMAGE,
    ensure_disk,
    exec_step,
    normalize_region,
    open_client,
    run_steps,
)


class Disk:
    def __init__(self, name):
        self.name = name
        self.id = "dsk-" + name


class Client:
    def __init__(self, names):
        self.disks = [Disk(name) for name in names]
        self.created = []

    def list_disks(self, name=None):
        if name is None:
            return list(self.disks)
        return [disk for disk in self.disks if disk.name == name]

    def create_disk(self, **kwargs):
        self.created.append(kwargs)
        disk = Disk(kwargs["name"])
        self.disks.append(disk)
        return SimpleNamespace(disk=disk, token="do-not-log")


class ExecDisk:
    def __init__(self):
        self.puts = []
        self.execs = []

    def put_object(self, key, body, content_type=None):
        self.puts.append(key)

    def exec(self, command, **kwargs):
        self.execs.append((command, kwargs))
        result = SimpleNamespace(exit_code=0, stdout="{}\n", stderr="")
        if kwargs.get("stream"):
            return SimpleNamespace(wait=lambda: result)
        return result


class ArchilRunTest(unittest.TestCase):
    def test_region_shortcuts(self):
        self.assertEqual(normalize_region("us-east-1"), "aws-us-east-1")
        self.assertEqual(normalize_region("aws-us-west-2"), "aws-us-west-2")
        self.assertEqual(normalize_region(" gcp-us-central1 "), "gcp-us-central1")

    def test_reuses_a_disk_with_the_same_name(self):
        client = Client(["squatscope", "other"])
        disk = ensure_disk(client, "squatscope")
        self.assertEqual(disk.name, "squatscope")
        self.assertEqual(client.created, [])

    def test_refuses_a_sixth_disk(self):
        client = Client(["a", "b", "c", "d", "e"])
        with self.assertRaises(RuntimeError):
            ensure_disk(client, "squatscope")
        self.assertEqual(client.created, [])

    def test_creates_one_managed_disk_when_there_is_room(self):
        client = Client(["notes"])
        disk = ensure_disk(client, "squatscope")
        self.assertEqual(disk.name, "squatscope")
        self.assertEqual(client.created, [{"name": "squatscope"}])

    def test_exec_stays_on_the_default_size(self):
        disk = ExecDisk()
        result = exec_step(disk, "generate", "2026-12-10")
        self.assertEqual(result.exit_code, 0)
        command, kwargs = disk.execs[0]
        self.assertIn("generate", command)
        self.assertIn("--date 2026-12-10", command)
        self.assertEqual(kwargs["base_image"], BASE_IMAGE)
        for banned in ("network", "vcpu_count", "mem_size_mib", "vcpuCount", "memSizeMib"):
            self.assertNotIn(banned, kwargs)
        self.assertNotIn("stream", kwargs)

    def test_report_exec_is_one_streamed_call_with_the_model_env(self):
        disk = ExecDisk()
        env = {
            "SQUATSCOPE_LLM_BASE_URL": "https://models.github.ai/inference",
            "SQUATSCOPE_LLM_API_KEY": "secret",
            "SQUATSCOPE_LLM_MODEL": "openai/gpt-4o-mini",
        }
        exec_step(disk, "report", "2026-12-10", env=env)
        _, kwargs = disk.execs[0]
        self.assertTrue(kwargs["stream"])
        self.assertEqual(kwargs["env"]["SQUATSCOPE_LLM_API_KEY"], "secret")
        self.assertIn("PATH", kwargs["env"])
        for banned in ("network", "vcpu_count", "mem_size_mib"):
            self.assertNotIn(banned, kwargs)

    def test_a_timed_out_step_is_a_failure(self):
        cases = [
            SimpleNamespace(exit_code=None, stdout="", stderr=""),
            SimpleNamespace(exit_code=None, status="timed_out", stdout="", stderr=""),
            SimpleNamespace(exit_code=0, status="failed", stdout="", stderr=""),
            SimpleNamespace(exit_code=0, status="error", stdout="", stderr=""),
        ]
        for result in cases:
            disk = ExecDisk()
            disk.result = result

            def exec_once(command, result=result, **kwargs):
                disk.execs.append((command, kwargs))
                if kwargs.get("stream"):
                    return SimpleNamespace(wait=lambda: result)
                return result

            disk.exec = exec_once
            with self.assertRaises(RuntimeError) as caught:
                run_steps(disk, ["enrich"], "2026-12-10")
            message = str(caught.exception)
            self.assertIn("enrich", message)
            self.assertIn("five-minute exec limit", message)

    def test_a_run_is_one_exec_per_step(self):
        disk = ExecDisk()
        outputs = run_steps(disk, ["generate", "enrich", "diff"], "2026-12-10")
        self.assertEqual([item["step"] for item in outputs], ["generate", "enrich", "diff"])
        self.assertEqual(len(disk.execs), 3)
        self.assertTrue(any(key.endswith("squatscope/scoring.py") for key in disk.puts))
        self.assertTrue(all(key.startswith("_code/") for key in disk.puts))

    def test_open_client_does_not_run_without_a_key(self):
        env = {"ARCHIL_REGION": "us-east-1"}
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(RuntimeError):
                open_client()


if __name__ == "__main__":
    unittest.main()
