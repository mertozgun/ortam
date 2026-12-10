"""python3 -m unittest discover -s images"""
import os
import shutil
import subprocess
import tempfile
import unittest

import check_base


class CheckBase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.owners = {}
        real, check_base.owner = check_base.owner, lambda path: self.owners.get(os.path.relpath(path, self.dir), (0, 0))
        self.addCleanup(setattr, check_base, "owner", real)
        for link, target in {"bin": "usr/bin", "sbin": "usr/sbin", "lib": "usr/lib"}.items():
            os.symlink(target, os.path.join(self.dir, link))
        for name, mode in check_base.PLATFORM_FILES.items():
            with open(os.path.join(check_base.ROOTFS, name)) as f:
                self.write(name, f.read(), mode)
        for program in [*check_base.PROGRAMS, "usr/lib/systemd/systemd"]:
            self.write(program if program.startswith("usr/") else f"usr/{program}", "", 0o4755 if program.endswith("sudo") else 0o755)
        self.link("usr/sbin/init", "../lib/systemd/systemd")
        for target in check_base.TARGETS:
            self.write(f"usr/lib/systemd/system/{target}", "[Unit]\n" + ("Requires=multi-user.target\n" if target == "graphical.target" else ""))
        self.link("usr/lib/systemd/system/default.target", "graphical.target")
        for unit, target in check_base.STARTED_BY.items():
            self.link(f"usr/lib/systemd/system/{target}.wants/{unit}", f"/usr/lib/systemd/system/{unit}")
        os.makedirs(os.path.join(self.dir, "usr/lib/modules"))
        os.makedirs(os.path.join(self.dir, "home/developer"))
        self.owners["home/developer"] = (1000, 1000)
        self.write("etc/fstab", "# the Sandbox's disk\n/dev/vda / ext4 rw 0 1\n")
        self.write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndeveloper:x:1000:1000::/home/developer:/bin/bash\n")
        self.write("etc/group", "root:x:0:\ndeveloper:x:1000:\n")
        self.write("etc/sudoers", "Defaults env_reset\n@includedir /etc/sudoers.d\n")
        self.write("etc/profile", "PATH=/usr/bin\nfor i in /etc/profile.d/*.sh; do . $i; done\n")
        self.write("etc/profile.d/bash_completion.sh", "AWKPATH=x\n")
        self.write("etc/machine-id", "")
        self.write("etc/systemd/system.conf", "[Manager]\n#DefaultEnvironment=\n")
        self.link("etc/resolv.conf", "/run/ortam/resolv.conf")
        self.write("etc/ssh/ssh_config", "")

    def write(self, name, content, mode=0o644):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.lexists(path):
            os.unlink(path)
        with open(path, "w") as f:
            f.write(content)
        os.chmod(path, mode)

    def link(self, name, target):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.lexists(path):
            os.unlink(path)
        os.symlink(target, path)

    def remove(self, name):
        os.unlink(os.path.join(self.dir, name))

    def refused(self, *wanted):
        self.assertEqual(check_base.problems(self.dir), list(wanted))

    def test_what_build_base_makes_is_accepted(self):
        self.refused()

    def test_every_platform_file_is_there_unchanged_and_roots(self):
        for name, mode in check_base.PLATFORM_FILES.items():
            with self.subTest(name):
                with open(os.path.join(check_base.ROOTFS, name)) as f:
                    content = f.read()
                self.write(name, content + "# changed\n", mode)
                self.refused(f"/{name} is not images/rootfs/{name}")
                self.write(name, content, mode ^ 0o022)
                self.refused(f"/{name} is not root's with mode {mode:o}")
                self.write(name, content, mode)
                self.owners[name] = (1000, 1000)
                self.refused(f"/{name} is not root's with mode {mode:o}")
                del self.owners[name]
                self.remove(name)
                self.assertIn(f"/{name} is missing or behind a link", check_base.problems(self.dir))
                self.write(name, content, mode)
        self.refused()

    def test_every_program_the_platform_runs_is_there(self):
        for program in check_base.PROGRAMS:
            with self.subTest(program):
                path = check_base.Root(self.dir).path(program)
                os.chmod(path, 0o644)
                self.refused(f"/{program} is missing or not executable")
                os.unlink(path)
                self.refused(f"/{program} is missing or not executable")
                with open(path, "w"):
                    os.chmod(path, 0o4755)
        os.chmod(os.path.join(self.dir, "usr/bin/sudo"), 0o755)
        self.refused("/usr/bin/sudo is not root's and setuid")
        os.chmod(os.path.join(self.dir, "usr/bin/sudo"), 0o4755)
        self.owners["usr/bin/sudo"] = (1000, 1000)
        self.refused("/usr/bin/sudo is not root's and setuid")

    def test_a_link_out_of_the_image_is_not_followed_to_the_host(self):
        with tempfile.NamedTemporaryFile() as of_host:
            os.chmod(of_host.name, 0o755)
            self.link("usr/sbin/ip", of_host.name)
            self.refused("/usr/sbin/ip is missing or not executable")
            self.link("usr/sbin/ip", "../../../../../../../../.." + of_host.name)
            self.refused("/usr/sbin/ip is missing or not executable")
        self.link("usr/sbin/ip", "ip")
        with self.assertRaisesRegex(OSError, "too many links"):
            check_base.problems(self.dir)

    def test_the_units_are_started_and_nothing_changes_them(self):
        for unit, target in check_base.STARTED_BY.items():
            with self.subTest(unit):
                wants = f"usr/lib/systemd/system/{target}.wants/{unit}"
                self.remove(wants)
                self.refused(f"/{wants} does not start {unit}")
                self.link(wants, "/usr/lib/systemd/system/another.service")
                self.refused(f"/{wants} does not start {unit}")
                self.link(wants, f"../{unit}")
                self.refused()
                for mask in (f"etc/systemd/system/{unit}", f"usr/local/lib/systemd/system/{unit}", f"etc/systemd/system/{unit}.d",
                             f"etc/systemd/system/{target}.wants/{unit}"):
                    self.link(mask, "/dev/null")
                    self.refused(f"/{mask} changes {unit}")
                    self.remove(mask)
                drop_in = f"usr/lib/systemd/system/{unit}.d"
                self.write(f"{drop_in}/a.conf", "[Service]\nExecStart=\n")
                self.refused(f"/{drop_in} changes {unit}")
                shutil.rmtree(os.path.join(self.dir, drop_in))
        self.write("etc/systemd/system.conf.d/mine.conf", "[Manager]\nDefaultEnvironment=PATH=/bin\n")
        self.refused("/etc/systemd/system.conf.d/mine.conf sets DefaultEnvironment")
        self.remove("etc/systemd/system.conf.d/mine.conf")
        self.write("etc/systemd/system.conf.d/ortam.conf", "")
        self.refused("/etc/systemd/system.conf.d/ortam.conf is read in place of /usr/lib/systemd/system.conf.d/ortam.conf")

    def test_the_boot_reaches_the_units(self):
        none = "the default target is neither multi-user.target nor a graphical.target that requires it"
        self.link("usr/lib/systemd/system/default.target", "multi-user.target")
        self.refused()
        self.link("etc/systemd/system/default.target", "/usr/lib/systemd/system/rescue.target")
        self.refused(none)
        # The one systemd takes counts.
        self.link("etc/systemd/system/default.target", "/usr/lib/systemd/system/multi-user.target")
        self.link("etc/systemd/system.control/default.target", "/usr/lib/systemd/system/rescue.target")
        self.refused(none)
        self.remove("etc/systemd/system.control/default.target")
        self.refused()
        self.link("etc/systemd/system/default.target", "/usr/lib/systemd/system/multi-user.target")
        self.link("usr/lib/systemd/system/default.target", "rescue.target")
        self.refused()
        self.remove("etc/systemd/system/default.target")
        self.refused(none)
        self.remove("usr/lib/systemd/system/default.target")
        self.refused(none)
        self.link("usr/lib/systemd/system/default.target", "multi-user.target")
        self.remove("usr/lib/systemd/system/multi-user.target")
        self.refused("/usr/lib/systemd/system/multi-user.target is missing")
        self.write("usr/lib/systemd/system/multi-user.target", "[Unit]\n")
        self.link("usr/lib/systemd/system/default.target", "graphical.target")
        self.write("usr/lib/systemd/system/graphical.target", "[Unit]\n")
        self.refused(none)
        self.write("usr/lib/systemd/system/graphical.target", "[Unit]\nRequires=multi-user.target\n")
        self.link("usr/lib/systemd/system/default.target", "graphical.target")
        for target in check_base.TARGETS:
            self.link(f"etc/systemd/system/{target}", "/dev/null")
            self.refused(f"/etc/systemd/system/{target} changes {target}")
            self.remove(f"etc/systemd/system/{target}")

    def test_a_directory_that_is_a_link_is_not_followed(self):
        os.rename(os.path.join(self.dir, "usr/lib/ortam"), os.path.join(self.dir, "usr/lib/elsewhere"))
        self.link("usr/lib/ortam", "elsewhere")
        self.refused("/usr/lib/ortam/contract is missing or behind a link", "/usr/lib/ortam/early is missing or behind a link")

    def test_systemd_is_init(self):
        self.write("usr/sbin/init", "", 0o755)
        self.refused("/sbin/init is not systemd")
        self.remove("usr/sbin/init")
        self.refused("/sbin/init is not systemd")

    def test_no_disk_is_mounted_by_letter_or_by_the_base(self):
        self.write("etc/fstab", "/dev/vda / ext4 rw 0 1\n/dev/vdb /lib/modules ext4 ro 0 0\n")
        self.refused("/etc/fstab mounts something besides /", "/etc/fstab names a disk by its letter")
        self.write("etc/fstab", "/dev/vda / ext4 rw 0 1\nLABEL=x /lib/modules ext4 ro 0 0\n")
        self.refused("/etc/fstab mounts something besides /")
        self.write("etc/fstab", "")
        self.refused("/etc/fstab mounts something besides /")
        self.write("etc/fstab", "/dev/vda / ext4 rw 0 1\n")
        self.write("etc/systemd/system/scratch.mount", "[Mount]\nWhat=/dev/vdd\n")
        self.refused("/etc/systemd/system/scratch.mount names a disk by its letter")
        self.remove("etc/systemd/system/scratch.mount")
        self.write("opt/scratch.mount", "[Mount]\nWhat=/dev/vdd\n")
        self.link("etc/systemd/system/scratch.mount", "/opt/scratch.mount")
        self.refused("/etc/systemd/system/scratch.mount names a disk by its letter")
        self.remove("etc/systemd/system/scratch.mount")
        self.write("usr/local/lib/systemd/system/scratch.mount", "[Mount]\nWhat=/dev/vdd\n")
        self.refused("/usr/local/lib/systemd/system/scratch.mount names a disk by its letter")

    def test_the_developer_is_1000_with_a_home_of_its_own(self):
        user = "the user developer is not 1000:1000 with /home/developer and /bin/bash"
        for line in ("developer:x:1001:1000::/home/developer:/bin/bash", "developer:x:1000:1000::/home/dev:/bin/bash",
                     "developer:x:1000:1000::/home/developer:/bin/false"):
            self.write("etc/passwd", line + "\n")
            self.assertIn(user, check_base.problems(self.dir))
        self.write("etc/passwd", "developer:x:1000:1000::/home/developer:/bin/bash\nother:x:1000:1000::/:/bin/sh\n")
        self.refused("the user id 1000 is not developer's alone")
        self.write("etc/passwd", "developer:x:1000:1000::/home/developer:/bin/bash\n")
        self.write("etc/group", "developer:x:1001:\n")
        self.refused("the group developer is not 1000")
        self.write("etc/group", "developer:x:1000:\n")
        self.owners["home/developer"] = (0, 0)
        self.refused("/home/developer is not the developer's directory")

    def test_the_path_hooks_are_read(self):
        self.write("etc/sudoers", "Defaults env_reset\n#includedir /etc/sudoers.d\n")
        self.refused()
        self.write("etc/sudoers.d/zz", "Defaults secure_path=/bin\n")
        self.refused("/etc/sudoers.d/zz is in the image")
        self.remove("etc/sudoers.d/zz")
        sudoers = "/etc/sudoers does not end with reading /etc/sudoers.d"
        for content in ("Defaults env_reset\n#includedir_not /etc/sudoers.d\n", "", "# @includedir /etc/sudoers.d\n",
                        "@includedir /etc/sudoers.d\ndeveloper ALL=(ALL) PASSWD: ALL\n",
                        "@includedir /etc/sudoers.d\n@includedir /etc/sudoers.local\n"):
            self.write("etc/sudoers", content)
            self.refused(sudoers)
        self.remove("etc/sudoers")
        self.refused(sudoers)
        self.write("etc/sudoers", "@includedir /etc/sudoers.d\n# the\n#end\n")
        self.refused()
        profile = "/etc/profile does not read /etc/profile.d, or sets PATH after it"
        loop = "for i in /etc/profile.d/*.sh; do . $i; done\n"
        for content in ("PATH=/bin\n", "# " + loop, loop + "PATH=/bin\n", loop + "export PATH=/bin\n"):
            self.write("etc/profile", content)
            self.refused(profile)
        self.remove("etc/profile")
        self.refused(profile)
        self.write("etc/profile", loop)
        for name in ("zzz.sh", "ZZZ.sh", "_zz-path.sh", "zz_ortam-path.sh"):
            self.write(f"etc/profile.d/{name}", "PATH=/bin\n")
            self.refused(f"/etc/profile.d/{name} is read after zz-ortam.sh")
            self.remove(f"etc/profile.d/{name}")

    def test_the_login_path_ends_with_the_tools(self):
        hook = os.path.join(check_base.ROOTFS, "etc/profile.d/zz-ortam.sh")
        tools = "/run/ortam-tools/bin"
        for path, wanted in {
            None: tools,
            "": tools,
            "/a": f"/a:{tools}",
            "/a:/b": f"/a:/b:{tools}",
            f"/a:{tools}": f"/a:{tools}",
            f"/a:{tools}:/snap/bin": f"/a:/snap/bin:{tools}",
            f"{tools}:/a:{tools}:{tools}:/b": f"/a:/b:{tools}",
            f"/a:{tools}x:/x{tools}": f"/a:{tools}x:/x{tools}:{tools}",
            tools: tools,
        }.items():
            for shell in ("/bin/sh", "/bin/bash"):
                env = {} if path is None else {"PATH": path}
                script = f". {hook}; /usr/bin/env | /usr/bin/grep ^PATH="
                got = subprocess.run([shell, "-euc", f"unset PATH; {script}" if path is None else script], env=env, capture_output=True, text=True)
                self.assertEqual((got.stdout, got.stderr), (f"PATH={wanted}\n", ""), (shell, path))

    def test_nothing_of_one_machine_is_in_the_image(self):
        with tempfile.NamedTemporaryFile() as of_host:
            self.link("etc/machine-id", of_host.name)
            self.refused("/etc/machine-id is not an empty file")
        self.write("etc/machine-id", "0123\n")
        self.write("usr/lib/modules/6.8.0/modules.dep", "")
        self.write("etc/resolv.conf", "nameserver 192.0.2.1\n")
        self.write("etc/ssh/ssh_host_ed25519_key", "")
        self.assertIn("/etc/resolv.conf is not a link to /run/ortam/resolv.conf", check_base.problems(self.dir))
        self.link("etc/resolv.conf", "/run/systemd/resolve/stub-resolv.conf")
        self.refused(
            "/lib/modules is not an empty directory",
            "/etc/machine-id is not an empty file",
            "/etc/resolv.conf is not a link to /run/ortam/resolv.conf",
            "/etc/ssh/ssh_host_ed25519_key is in the image",
        )


if __name__ == "__main__":
    unittest.main()
