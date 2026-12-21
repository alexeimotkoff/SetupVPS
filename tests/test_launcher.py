import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


class SourceLauncherTests(unittest.TestCase):
    def run_script(self, script, *args):
        entry = Path(__file__).resolve().parents[1] / script
        with tempfile.TemporaryDirectory() as directory:
            return subprocess.run(
                [sys.executable, "-E", "-X", "utf8", "-B", str(entry), *args], cwd=directory,
                env=dict(os.environ, QT_QPA_PLATFORM="offscreen", XDG_CONFIG_HOME=directory),
                capture_output=True, encoding="utf8", errors="replace", timeout=30,
            )

    def test_console_help_from_another_directory(self):
        result = self.run_script("setup_vps.py", "--lang", "en", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--credentials-by-alias", result.stdout)

    @unittest.skipUnless(importlib.util.find_spec("PySide6"), "PySide6 required")
    def test_desktop_finds_its_icon_and_server_payload_from_another_directory(self):
        result = self.run_script("setup_desktop.py", "--self-test")
        self.assertEqual(result.returncode, 0, result.stderr)


@unittest.skipUnless(os.name == "nt", "Требуется Windows cmd.exe")
class LauncherTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.cwd = Path(folder.name)
        shutil.copyfile(Path(__file__).resolve().parents[1] / "setup.cmd", self.cwd / "setup.cmd")
        self.env = dict(os.environ, PATH=str(Path(os.environ["SystemRoot"]) / "System32"))

    def test_missing_python_keeps_double_click_window_open(self):
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = subprocess.SW_HIDE
        with subprocess.Popen(
            [os.environ["COMSPEC"], "/d", "/c", "setup.cmd 2>setup-error.txt"], cwd=self.cwd,
            env=self.env,
            creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup,
        ) as process:
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    process.wait(timeout=2)
            finally:
                process.kill()
        self.assertIn("Установите Python", (self.cwd / "setup-error.txt").read_text("utf-8"))

    def test_successful_double_click_exits_without_a_keypress(self):
        (self.cwd / "setup_vps.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
        self.env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + self.env["PATH"]
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = subprocess.SW_HIDE
        result = subprocess.run(
            [os.environ["COMSPEC"], "/d", "/c", "setup.cmd"], cwd=self.cwd, env=self.env,
            creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup, timeout=10,
        )
        self.assertEqual(result.returncode, 0)

    def test_missing_python_exits_with_instructions_for_cli_and_redirected_input(self):
        for arguments in ([], ["--list-aliases"]):
            with self.subTest(arguments=arguments), subprocess.Popen(
                [os.environ["COMSPEC"], "/d", "/c", "setup.cmd", *arguments], cwd=self.cwd,
                env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            ) as process:
                try:
                    # Keep the pipe open, like a caller waiting for the launcher to finish.
                    self.assertEqual(process.wait(timeout=4), 1)
                finally:
                    process.kill()
                    out, error = process.communicate()
                self.assertFalse(out.strip())
                self.assertIn("Установите Python", error.decode("utf-8"))
                self.assertIn("PATH", error.decode("utf-8"))

    def test_arguments_and_python_exit_status_are_preserved(self):
        (self.cwd / "setup_vps.py").write_text(
            'import sys\nsys.exit(37 if sys.argv[1:] == ["--alias", "my-vps"] else 99)\n',
            encoding="utf-8",
        )
        self.env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + self.env["PATH"]
        result = subprocess.run(
            [os.environ["COMSPEC"], "/d", "/c", "setup.cmd", "--alias", "my-vps"],
            cwd=self.cwd, env=self.env, capture_output=True, stdin=subprocess.DEVNULL, timeout=10,
        )
        self.assertEqual(result.returncode, 37)

    @unittest.skipUnless(shutil.which("git"), "Требуется git archive")
    def test_source_zip_runs_on_windows_after_packaging_on_a_lf_checkout(self):
        source = Path(__file__).resolve().parents[1]
        repo = self.cwd / "repo"
        repo.mkdir()
        (repo / "setup.cmd").write_bytes((source / "setup.cmd").read_bytes().replace(b"\r\n", b"\n"))
        if (source / ".gitattributes").is_file():
            shutil.copyfile(source / ".gitattributes", repo / ".gitattributes")
        git_env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

        def git(*args):
            return subprocess.check_output(
                ["git", "-c", "core.autocrlf=false", "-C", str(repo), *args], env=git_env,
                stderr=subprocess.PIPE,
            )

        git("init", "-q")
        git("add", ".")
        tree = git("write-tree").decode("ascii").strip()
        with zipfile.ZipFile(io.BytesIO(git("archive", "--format=zip", tree))) as archive:
            (self.cwd / "setup.cmd").write_bytes(archive.read("setup.cmd"))
        result = subprocess.run(
            [os.environ["COMSPEC"], "/d", "/c", "setup.cmd", "--list-aliases"],
            cwd=self.cwd, env=self.env, capture_output=True, stdin=subprocess.DEVNULL, timeout=10,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("Установите Python".encode("utf-8"), result.stderr)
