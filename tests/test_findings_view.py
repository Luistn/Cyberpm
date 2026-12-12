import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cyberpm_gui import Cyberpm, collected_findings
from findings_view import organize, group_for, observation_evidence


class FindingsViewTests(unittest.TestCase):
    def test_badge_counts_unique_collection_rows_including_information(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "example.invalid"
            (base / "01_recon").mkdir(parents=True)
            (base / "04_crawl").mkdir()
            (base / "07_params").mkdir()
            (base / "01_recon/dominio_dados.json").write_text(
                json.dumps(
                    {
                        "alvo": "example.invalid",
                        "campos": {
                            "Nome do titular": "Organização de teste",
                            "Titular / organização": "Organização de teste",
                            "DNS A": "192.0.2.1",
                            "IPs públicos": "192.0.2.1",
                        },
                    }
                )
            )
            (base / "04_crawl/urls.txt").write_text(
                "https://example.invalid/\nhttps://example.invalid:443/#top\nhttps://example.invalid/style.css\n"
            )
            (base / "07_params/com_param.txt").write_text("https://example.invalid/\n")
            app = Cyberpm.__new__(Cyberpm)
            app.output_dir = str(base)
            counts = []
            banners = []
            app.alert_count = SimpleNamespace(set=counts.append)
            app.alert_banner = SimpleNamespace(set=banners.append)
            app.sync_findings()
            app.sync_findings()
            self.assertEqual(counts, ["2", "2"])
            self.assertIn("0 vulnerabilidades confirmadas", banners[-1])

    def test_saved_api_responses_keep_status_attached_to_method(self):
        target = "example.invalid"
        url = "https://example.invalid/api/items"
        rows = organize(
            [
                ("INFORMATIVO", target, "Resultado de API", f"{method} {url} · HTTP {status}", "results.tsv")
                for method, status in [("GET", 200), ("PUT", 403), ("DELETE", 405)]
            ],
            target,
        )
        self.assertEqual(len(rows), 1)
        self.assertIn("GET HTTP 200", rows[0][3])
        self.assertIn("PUT HTTP 403", rows[0][3])
        self.assertIn("DELETE HTTP 405", rows[0][3])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api_resultados.tsv"
            path.write_text("url\tmethod\tstatus\n")
            path.with_suffix(".json").write_text(
                json.dumps(
                    [
                        {
                            "url": url,
                            "method": "GET",
                            "status": 200,
                            "content_type": "application/json",
                            "structure": "JSON objeto: 2 campos",
                        },
                        {"url": url, "method": "PUT", "status": 403},
                        {"url": "https://foreign.invalid/api", "method": "DELETE", "status": 200},
                    ]
                )
            )
            evidence = observation_evidence(path, rows[0][3])
            self.assertIn("Método: GET", evidence)
            self.assertIn("HTTP: 403", evidence)
            self.assertIn("application/json", evidence)
            self.assertIn("não armazenado", evidence)
            self.assertNotIn("foreign.invalid", evidence)

    def test_static_assets_filtered_and_default_ports_deduplicated(self):
        target = "example.invalid"
        values = [
            "https://example.invalid",
            "https://example.invalid:443/",
            "https://example.invalid/#section",
            "https://example.invalid/styles.CSS?v=2",
            "https://example.invalid/styles%2Ecss",
            "https://example.invalid/app.js",
            "https://example.invalid/font.woff2",
            "https://example.invalid/logo.png",
            "https://example.invalid/page?id=1",
            "https://example.invalid/page?id=2",
        ]
        rows = organize(
            [("INFORMATIVO", target, "URLs", url, f"file-{index}") for index, url in enumerate(values)], target
        )
        self.assertEqual(
            [row[3] for row in rows],
            ["https://example.invalid/", "https://example.invalid/page?id=1", "https://example.invalid/page?id=2"],
        )
        self.assertEqual(len(rows[0][4].splitlines()), 3)

    def test_whois_single_record_and_deduplicated_fields_in_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dominio_dados.json"
            fields = {
                "Nome do titular": "Organização de teste",
                "Titular / organização": "Organização de teste",
                "E-mail administrativo": "admin@example.invalid",
                "E-mail técnico": "admin@example.invalid",
                "Endereço": "Rua de teste",
                "DNS TXT": "unrelated verification token",
                "RDAP": "Consulta concluída",
            }
            path.write_text(json.dumps({"alvo": "example.invalid", "campos": fields}))
            rows = organize(
                [
                    ("INFORMATIVO", "example.invalid", "Registro do domínio / DNS", f"{label}: {value}", str(path))
                    for label, value in fields.items()
                ],
                "example.invalid",
            )
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][2], "WHOIS / RDAP")
            evidence = observation_evidence(path, rows[0][3])
            self.assertEqual(evidence.count("Organização de teste"), 1)
            self.assertEqual(evidence.count("admin@example.invalid"), 1)
            self.assertIn("Rua de teste", evidence)
            self.assertNotIn("DNS TXT", evidence)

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
                self.assertEqual(app.alert_count.get(), "1")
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
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(group_for(row[2]) == "Informações do alvo" for row in rows))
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

    def test_collection_badge_keeps_confirmed_count_distinct(self):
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
            self.assertEqual(counts, ["2"])
            rows = collected_findings(base)
            self.assertEqual(len(rows), 2)
            self.assertEqual(sum(group_for(row[2]) == "Achados confirmados" for row in rows), 1)
