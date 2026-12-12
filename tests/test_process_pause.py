import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ui import process, process_pause


class ProcessPauseTests(unittest.TestCase):
    def wait_for(self, condition):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.02)
        self.fail("A fixture de execução não atingiu o estado esperado.")

    def test_pause_stops_parent_and_detached_child_then_resumes_both(self):
        child_code = (
            "import sys,time\nfrom pathlib import Path\np=Path(sys.argv[1])\n"
            'while True:\n with p.open("a") as stream: stream.write(".")\n time.sleep(0.02)\n'
        )
        parent_code = (
            "import subprocess,sys,time\nfrom pathlib import Path\n"
            "root=Path(sys.argv[1])\n"
            'child=subprocess.Popen([sys.executable,"-c",sys.argv[2],str(root/"child.log")],start_new_session=True)\n'
            '(root/"child.pid").write_text(str(child.pid))\n'
            'while True:\n with (root/"parent.log").open("a") as stream: stream.write(".")\n time.sleep(0.02)\n'
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc = process.start([sys.executable, "-c", parent_code, directory, child_code], cwd=root)
            try:
                self.wait_for(lambda: (root / "child.log").exists() and (root / "parent.log").exists())
                self.assertTrue(process.suspend(proc))
                self.assertTrue(process.suspend(proc))  # repeated clicks cannot nest native suspend counts
                time.sleep(0.1)
                sizes = tuple((root / name).stat().st_size for name in ("parent.log", "child.log"))
                time.sleep(0.25)
                self.assertEqual(sizes, tuple((root / name).stat().st_size for name in ("parent.log", "child.log")))
                self.assertIsNone(proc.poll())
                process.resume(proc)
                self.wait_for(
                    lambda: all(
                        (root / name).stat().st_size > size
                        for name, size in zip(("parent.log", "child.log"), sizes, strict=True)
                    )
                )
            finally:
                process.resume(proc)
                if (root / "child.pid").exists():
                    child_pid = int((root / "child.pid").read_text())
                    try:
                        os.kill(child_pid, 15)
                    except ProcessLookupError:
                        pass
                proc.kill()
                proc.communicate(timeout=5)

    def test_failed_child_pause_rolls_back_before_ui_can_show_paused(self):
        proc = Mock(pid=6100)
        proc.poll.return_value = None
        proc._cyberpm_suspended = {}
        with (
            patch.object(process_pause, "_snapshot", return_value={6100: 1, 6101: 6100}),
            patch.object(process_pause, "_suspend", side_effect=["root-reference", PermissionError("denied")]),
            patch.object(process_pause, "_resume") as resume,
        ):
            with self.assertRaises(PermissionError):
                process.suspend(proc)
        resume.assert_called_once_with(6100, "root-reference")
        self.assertEqual(proc._cyberpm_suspended, {})

    def test_finished_process_does_not_enter_paused_state(self):
        proc = Mock()
        proc.poll.return_value = 0
        self.assertFalse(process.suspend(proc))
