"""The container engines: which one is used, and where podman's and docker's command lines differ.

No engine is started here. A stand-in program that writes down what it was asked takes the place of podman and docker.
"""
import os
import unittest

from helpers import TempHome, put
from llmc import cli, container, policy, prep

FAKE = """#!/bin/sh
echo "$(basename "$0") $*" >> "{log}"
case "$1" in
  version) [ -e "{base}/engine-runs" ] && echo 29.0.0 || exit 1;;
  info) [ -e "{base}/engine-runs" ] || exit 125;;
  machine) echo '[]';;
  image) [ -e "{base}/image-built" ] || exit 1;;
esac
"""


class EngineCase(TempHome):
    def setUp(self):
        super().setUp()
        self.bin = os.path.join(self.base, "bin")
        os.makedirs(self.bin)
        self.log = os.path.join(self.base, "calls")
        self.saved = (os.environ["PATH"], container.LOCATIONS, os.environ.pop("TZ", None))
        os.environ["PATH"] = self.bin + ":/usr/bin:/bin"
        container.LOCATIONS = {"podman": (), "docker": ()}        # only what a test installs exists

    def tearDown(self):
        os.environ["PATH"], container.LOCATIONS = self.saved[:2]
        if self.saved[2] is not None:
            os.environ["TZ"] = self.saved[2]
        super().tearDown()

    def install(self, *names):
        for name in names:
            path = os.path.join(self.bin, name)
            put(path, FAKE.format(log=self.log, base=self.base))
            os.chmod(path, 0o755)

    def choose(self, name):
        with policy.edit("test", "x") as p:
            p["container"]["engine"] = name
        return policy.load()

    def calls(self):
        try:
            with open(self.log) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def run_args(self, pol, host_env=None):
        with policy.edit("test", "x") as p:
            policy.set_folder(p, self.proj, "rw")
        container.SHARED_PREFIXES = container.SHARED_PREFIXES + (self.base + "/",)
        d = prep.prepare(pol, "container", self.proj)
        return container.run_args(policy.load(), self.proj, ["true"], host_env or {}, d, tty=False)[0]


class Engines(EngineCase):
    def test_left_alone_llmc_takes_podman_then_docker(self):
        pol = policy.load()
        self.assertEqual(pol["container"]["engine"], "auto")
        with self.assertRaises(container.ContainerError) as e:
            container.exe(pol)
        self.assertIn("Neither podman nor docker", str(e.exception))
        self.assertEqual(container.machine_state(pol), "missing")
        self.install("docker")
        self.assertEqual((container.engine(pol), container.exe(pol)), ("docker", os.path.join(self.bin, "docker")))
        self.install("podman")
        self.assertEqual((container.engine(pol), container.exe(pol)), ("podman", os.path.join(self.bin, "podman")))
        self.assertEqual(container.installed(), {"podman": True, "docker": True})

    def test_the_named_engine_is_used_or_nothing(self):
        self.install("podman")
        pol = self.choose("docker")
        self.assertEqual(container.engine(pol), "docker")
        with self.assertRaises(container.ContainerError) as e:          # never the other one behind the person's back
            container.exe(pol)
        self.assertIn("docker is not installed", str(e.exception))
        self.install("docker")
        self.assertEqual(container.exe(pol), os.path.join(self.bin, "docker"))
        self.assertEqual(container.exe(self.choose("podman")), os.path.join(self.bin, "podman"))

    def test_an_unknown_engine_in_the_file_is_not_kept(self):
        policy.home().mkdir(parents=True, exist_ok=True)
        put(policy.policy_path(), {"container": {"engine": "sudo rm -rf", "packages": ["jq"]}})
        self.assertEqual(policy.load()["container"], {"engine": "auto", "tools": {}, "packages": ["jq"]})

    def test_same_recipe_and_image_name_for_both(self):
        self.install("podman", "docker")
        a, b = self.choose("podman"), self.choose("docker")
        self.assertEqual(container.containerfile(a), container.containerfile(b))
        self.assertEqual(container.image_tag(a), container.image_tag(b))

    def test_run_command_podman(self):
        self.install("podman")
        cmd = self.run_args(self.choose("podman"))
        self.assertEqual(cmd[:2], [os.path.join(self.bin, "podman"), "run"])
        self.assertIn("--tz=local", cmd)
        self.assertFalse([a for a in cmd if a.startswith("TZ")])

    def test_run_command_docker(self):
        self.install("docker")
        cmd = self.run_args(self.choose("docker"))
        self.assertEqual(cmd[:2], [os.path.join(self.bin, "docker"), "run"])
        self.assertFalse([a for a in cmd if a.startswith("--tz")])         # docker refuses the option
        zone = container.local_zone()
        if zone:
            self.assertIn(f"TZ={zone}", cmd)
        for same in ("--cap-drop=ALL", "--security-opt=no-new-privileges", "--cap-add=NET_ADMIN", "LLMC_BLOCK_HOST=1",
                     f"{self.proj}:{self.proj}:rw"):
            self.assertIn(same, cmd)
        specs = [cmd[i + 1].split(":")[1] for i, a in enumerate(cmd) if a == "-v"]
        self.assertEqual(len(specs), len(set(specs)))                       # docker refuses a destination given twice
        # The person's own TZ wins and, like every variable of theirs, is passed by name only.
        cmd = self.run_args(policy.load(), {"TZ": "Pacific/Auckland"})
        self.assertEqual(cmd[cmd.index("TZ") - 1], "-e")
        self.assertFalse([a for a in cmd if a.startswith("TZ=")])

    def test_docker_is_running_or_not(self):
        self.install("docker")
        pol = self.choose("docker")
        self.assertEqual(container.machine_state(pol), "stopped")
        with self.assertRaises(container.ContainerError) as e:
            container.ensure_machine(pol, create=True, quiet=True)
        self.assertIn("not running", str(e.exception))
        self.assertFalse([c for c in self.calls() if " machine " in c + " "])   # podman's machine commands: never
        put(os.path.join(self.base, "engine-runs"), "")
        self.assertEqual(container.machine_state(pol), "ready")
        container.ensure_machine(pol, create=False, quiet=True)
        self.assertFalse(container.image_exists(pol))
        put(os.path.join(self.base, "image-built"), "")
        self.assertTrue(container.image_exists(pol))
        self.assertIn(f"docker image inspect --format {{{{.Id}}}} {container.image_tag(pol)}", self.calls())

    def test_podman_states(self):
        self.install("podman")
        pol = self.choose("podman")
        self.assertEqual(container.machine_state(pol), "none")              # no machine listed
        put(os.path.join(self.base, "engine-runs"), "")
        self.assertEqual(container.machine_state(pol), "ready")
        put(os.path.join(self.base, "image-built"), "")
        self.assertTrue(container.image_exists(pol))
        self.assertIn(f"podman image exists {container.image_tag(pol)}", self.calls())

    def test_command_line(self):
        self.install("podman")
        self.assertEqual(cli.main(["engine", "docker"]), 0)
        self.assertEqual(policy.load()["container"]["engine"], "docker")
        self.assertEqual(cli.main(["engine", "auto"]), 0)
        self.assertEqual(container.engine(policy.load()), "podman")
        with self.assertRaises(SystemExit):
            cli.main(["engine", "lxc"])


class LinuxHost(EngineCase):
    """The same engines on a Linux machine: no virtual machine, any folder mountable, root possibly the host's."""

    def setUp(self):
        super().setUp()
        self.saved_linux, self.saved_se = container.linux, container.selinux_enforcing
        container.linux = lambda: True
        container.selinux_enforcing = lambda: False

    def tearDown(self):
        container.linux, container.selinux_enforcing = self.saved_linux, self.saved_se
        super().tearDown()

    def test_any_folder_can_be_mounted(self):
        self.assertTrue(container._mountable("/home/me/project"))
        self.assertTrue(container._mountable("/srv/data"))
        container.linux = lambda: False
        self.assertFalse(container._mountable("/home/me/project"))

    def test_there_is_no_machine_to_create(self):
        self.install("podman")
        pol = self.choose("podman")
        self.assertEqual(container.machine_state(pol), "stopped")           # never "none": nothing to `machine init`
        with self.assertRaises(container.ContainerError) as e:
            container.ensure_machine(pol, create=True, quiet=True)
        self.assertIn("podman info", str(e.exception))
        self.assertFalse([c for c in self.calls() if " machine " in c + " "])
        put(os.path.join(self.base, "engine-runs"), "")
        self.assertEqual(container.machine_state(pol), "ready")

    def test_docker_not_running_says_how_to_start_it_here(self):
        self.install("docker")
        with self.assertRaises(container.ContainerError) as e:
            container.ensure_machine(self.choose("docker"), create=False, quiet=True)
        self.assertIn("systemctl", str(e.exception))
        self.assertNotIn("Docker Desktop", str(e.exception))

    def test_no_engine_does_not_point_at_the_mac_sandbox(self):
        with self.assertRaises(container.ContainerError) as e:
            container.exe(policy.load())
        self.assertNotIn("macOS", str(e.exception))

    def test_a_root_that_is_the_hosts_root_runs_as_the_person(self):
        self.install("docker")                    # the stand-in says nothing about rootless: root is the host's root
        cmd = self.run_args(self.choose("docker"))
        self.assertIn(f"LLMC_RUN_AS={os.getuid()}:{os.getgid()}", cmd)
        self.assertIn("LLMC_HOST_OS=linux", cmd)
        self.assertIn("--add-host=host.docker.internal:host-gateway", cmd)

    def test_rootless_needs_no_change_of_user(self):
        self.install("podman")
        real, container.rootless = container.rootless, lambda pol: True
        try:
            cmd = self.run_args(self.choose("podman"))
        finally:
            container.rootless = real
        self.assertFalse([a for a in cmd if a.startswith("LLMC_RUN_AS")])
        self.assertIn("--tz=local", cmd)

    def test_selinux_does_not_relabel_the_persons_folders(self):
        self.install("podman")
        container.selinux_enforcing = lambda: True
        cmd = self.run_args(self.choose("podman"))
        self.assertIn("--security-opt=label=disable", cmd)
        self.assertFalse([a for a in cmd if ":z" in a or ":Z" in a])

    def test_the_entry_script_cuts_the_gateway_and_changes_user(self):
        self.assertIn("ip route show default", container.ENTRY)
        self.assertIn("--reuid=", container.ENTRY)
        self.assertEqual(container.ENTRY.count("exec "), 2)


if __name__ == "__main__":
    unittest.main()
