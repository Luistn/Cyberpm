import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from cyberpm_gui import Cyberpm
from findings_view import headline_count
from ui.log_model import LogModel


class ResultControlsTests(unittest.TestCase):
    def test_header_counts_collections_once_and_security_findings_individually(self):
        rows = [
            ("INFORMATIVO", "example.invalid", "URLs", f"https://example.invalid/page/{n}", "crawl.txt")
            for n in range(50)
        ]
        rows += [
            ("INFORMATIVO", "example.invalid", "APIs", f"https://example.invalid/api/{n}", "api.tsv") for n in range(10)
        ]
        rows += [
            ("INFORMATIVO", "example.invalid", "WHOIS / RDAP", "Registro do domínio", "domain.json"),
            ("INFORMATIVO", "example.invalid", "DNS / IPs", "IP observado", "domain.json"),
            ("MÉDIO", "example.invalid", "CVE potencial", "CVE fixture", "scanner.txt"),
            ("ALTO", "example.invalid", "Confirmado — fixture", "https://example.invalid/page", "verify.json"),
        ]
        self.assertEqual(headline_count(rows), 5)
        self.assertEqual(headline_count(rows + rows), 5)
        self.assertEqual(headline_count(rows[:50]), 1)

    def test_result_highlight_remains_steady_across_refreshes(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "example.invalid"
            (base / "04_crawl").mkdir(parents=True)
            (base / "04_crawl/urls.txt").write_text("https://example.invalid/page\n")
            app = Cyberpm.__new__(Cyberpm)
            app.output_dir = str(base)
            app.root = Mock()
            app.findings_btn = Mock()
            app.secrets_btn = Mock()
            app.ports_btn = Mock()
            app.ports_btn.state.return_value = ["disabled"]
            app.refresh_ports = Mock()
            app.sync_findings = Mock()
            for _ in range(3):
                app.refresh_result_buttons()
            self.assertEqual(
                [call.kwargs["style"] for call in app.findings_btn.configure.call_args_list],
                ["ResultAlert.TButton"] * 3,
            )
            (base / "04_crawl/urls.txt").write_text("")
            app.refresh_result_buttons()
            self.assertEqual(app.findings_btn.configure.call_args.kwargs["style"], "Accent.TButton")

    def test_terminal_toggle_controls_process_and_elapsed_clock(self):
        app = Cyberpm.__new__(Cyberpm)
        app.log_model = LogModel()
        app.log_pause_label = Mock()
        app.render_log_lines = Mock()
        app.proc = Mock()
        app.proc.poll.return_value = None
        app.running = True
        app.status = Mock()
        app.started = 1000
        app.elapsed = Mock()
        app.root = Mock()
        with (
            patch("cyberpm_gui.process.suspend", return_value=True) as suspend,
            patch("cyberpm_gui.process.resume") as resume,
            patch("cyberpm_gui.time.time", return_value=1010),
        ):
            app.toggle_log_pause()
            suspend.assert_called_once_with(app.proc)
            self.assertTrue(app.log_model.paused)
            app.tick()
            self.assertEqual(app.elapsed.set.call_args.args[0], "00:00:10")
            with patch("cyberpm_gui.time.time", return_value=1040):
                app.tick()
                self.assertEqual(app.elapsed.set.call_args.args[0], "00:00:10")
                app.toggle_log_pause()
            resume.assert_called_once_with(app.proc)
            self.assertFalse(app.log_model.paused)
            self.assertEqual(app.execution_paused_seconds, 30)

    def test_failed_pause_does_not_freeze_log_or_claim_execution_paused(self):
        app = Cyberpm.__new__(Cyberpm)
        app.log_model = LogModel()
        app.log_pause_label = Mock()
        app.proc = SimpleNamespace(poll=lambda: None)
        app.running = True
        app.root = Mock()
        with (
            patch("cyberpm_gui.process.suspend", side_effect=PermissionError("denied")),
            patch("cyberpm_gui.messagebox.showerror") as error,
        ):
            app.toggle_log_pause()
        self.assertFalse(app.log_model.paused)
        app.log_pause_label.set.assert_not_called()
        error.assert_called_once()
