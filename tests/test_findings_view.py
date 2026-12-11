import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cyberpm_gui import Cyberpm, collected_findings
from findings_view import organize, group_for, observation_evidence


class FindingsViewTests(unittest.TestCase):
    def test_saved_cve_rce_and_other_vulnerabilities_share_pending_group(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "example.invalid"
            for folder in ("10_cves", "09_vulns", "06_api", "26_headers"):
                (base / folder).mkdir(parents=True)
            source = base / "09_vulns/nuclei.txt"
            source.write_text("[CVE-2025-12345] https://example.invalid/page\n")
            (base / "10_cves/status.json").write_text(
                json.dumps({"evidence": [["CVE-2025-12345", "09_vulns/nuclei.txt"]]})
            )
            (base / "06_api/rce_reader.json").write_text(
                json.dumps(
                    {
                        "url": "https://example.invalid/api/items",
                        "verdict": "EXECUTION_LIKELY",
                        "evidence": ["fixture response observation"],
                    }
                )
            )
            headers = base / "26_headers/headers.txt"
            headers.write_text("HTTP/1.1 200 OK\n")
            (base / "achados.tsv").write_text(f"BAIXO\texample.invalid\tCabeçalhos\tHSTS ausente\t{headers}\n")
            rows = collected_findings(base)
            self.assertEqual(len(rows), 3)
            self.assertTrue(all(group_for(row[2]) == "A validar" for row in rows))
            self.assertTrue(any(row[2] == "CVE potencial" for row in rows))
            self.assertTrue(any(row[2].startswith("RCE") for row in rows))
            cve = next(row for row in rows if row[2] == "CVE potencial")
            self.assertIn("Linha 1:", observation_evidence(cve[4], cve[3]))

    def test_real_tree_groups_and_displays_concrete_evidence(self):
        import tkinter as tk
        from tkinter import ttk

        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(str(exc))
        root.withdraw()
        try:
            with tempfile.TemporaryDirectory() as directory:
                base = Path(directory) / "example.invalid"
                (base / "04_crawl").mkdir(parents=True)
                (base / "04_crawl/urls.txt").write_text("https://example.invalid/page\nhttps://foreign.invalid/no\n")
                app = Cyberpm.__new__(Cyberpm)
                app.output_dir = str(base)
                app.ftree = ttk.Treeview(root, columns=("sev", "cat", "msg"))
                app.detail = tk.Text(root)
                app.alert_count = tk.StringVar(root)
                app.alert_banner = tk.StringVar(root)
                app.sync_findings(force=True)
                groups = app.ftree.get_children()
                self.assertEqual([app.ftree.item(node, "text") for node in groups], ["URLs (1)"])
                leaf = app.ftree.get_children(groups[0])[0]
                app.ftree.selection_set(leaf)
                app.show_detail()
                detail = app.detail.get("1.0", "end")
                self.assertIn("Linha 1: https://example.invalid/page", detail)
                self.assertNotIn("foreign.invalid", detail)
                self.assertEqual(app.alert_count.get(), "0")
        finally:
            root.destroy()

    def test_groups_merge_urls_and_api_methods_keep_all_sources(self):
        target = "example.invalid"
        inputs = [
            ("URLs", "https://example.invalid/page", "crawl.txt"),
            ("Páginas de login", "https://example.invalid/page", "logins.txt"),
            ("URLs", "https://example.invalid/api/items", "crawl.txt"),
            ("Inventário de API", "https://example.invalid/api/items · método POST", "operations.tsv"),
            ("Resultado de API", "GET https://example.invalid/api/items · HTTP 200", "results.tsv"),
        ]
        rows = organize([("INFORMATIVO", target, *row) for row in inputs], target)
        self.assertEqual(len(rows), 2)
        urls = next(row for row in rows if row[2] == "URLs")
        self.assertEqual(urls[4], "crawl.txt\nlogins.txt")
        api = next(row for row in rows if row[2] == "APIs")
        self.assertIn("POST", api[3])
        self.assertIn("GET", api[3])
        self.assertEqual(set(api[4].splitlines()), {"crawl.txt", "operations.tsv", "results.tsv"})

    def test_scope_rejects_foreign_hosts_credentials_banners_and_bad_ports(self):
        inputs = [
            ("URLs", "https://foreign.invalid/"),
            ("URLs", "https://example.invalid.evil/"),
            ("URLs", "https://user:pass@example.invalid/"),
            ("URLs", "https://example.invalid:invalid/"),
            ("Inventário de API", "URL candidata · https://foreign.invalid/api"),
            ("Tecnologias / WAF", "banner unrelated tool version"),
            ("Crawl", "130 URLs identificadas"),
        ]
        rows = organize(
            [("INFORMATIVO", "example.invalid", cat, msg, "evidence") for cat, msg in inputs], "example.invalid"
        )
        self.assertEqual(rows, [])

    def test_dns_ips_are_contextual_and_not_counted_as_confirmed(self):
        target = "example.invalid"
        rows = organize(
            [
                ("INFORMATIVO", target, "Registro do domínio / DNS", msg, "domain.json")
                for msg in (
                    "DNS A: 192.0.2.1",
                    "IPs públicos: 192.0.2.1",
                    "Nome do titular: Organização de teste",
                    "Endereço: Rua de teste",
                )
            ],
            target,
        )
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(group_for(row[2]) == "Informações e evidências" for row in rows))
        self.assertTrue(all(target in row[3] for row in rows))

    def test_concrete_evidence_contains_only_matching_record(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "urls.txt"
            path.write_text("tool banner\nhttps://example.invalid/page\nhttps://foreign.invalid/\n")
            result = observation_evidence(path, "https://example.invalid/page")
            self.assertIn("Linha 2:", result)
            self.assertNotIn("banner", result)
            self.assertNotIn("foreign", result)
            self.assertIn("Nenhum trecho", observation_evidence(path, "absent"))

    def test_only_structured_confirmed_records_increment_badge(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "example.invalid"
            (base / "reports").mkdir(parents=True)
            (base / "04_crawl").mkdir()
            (base / "04_crawl/urls.txt").write_text("https://example.invalid/page\n")
            payload = {
                "achados": [
                    {
                        "veredito": "confirmado",
                        "evidencia": {"status": 200},
                        "reproducao": "saved reproduction",
                        "url": "https://example.invalid/page",
                        "nome": "Teste de fixture",
                        "severidade": "medio",
                    },
                    {
                        "veredito": "confirmado",
                        "url": "https://foreign.invalid/",
                        "evidencia": {"status": 200},
                        "reproducao": "fixture",
                    },
                    {"veredito": "confirmado", "url": "https://example.invalid/no-evidence"},
                ]
            }
            (base / "reports/verify_out.json").write_text(json.dumps(payload))
            app = Cyberpm.__new__(Cyberpm)
            app.output_dir = str(base)
            counts = []
            app.alert_count = SimpleNamespace(set=counts.append)
            app.sync_findings()
            self.assertEqual(counts, ["1"])
            rows = collected_findings(base)
            self.assertEqual(len(rows), 2)
            self.assertEqual(sum(group_for(row[2]) == "Achados confirmados" for row in rows), 1)
