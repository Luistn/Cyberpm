import tempfile
import json
import unittest
from pathlib import Path
from unittest.mock import Mock

from ui.inventory_notifications import messages, send_collection


class InventoryNotificationsTests(unittest.TestCase):
    def test_information_delivery_contains_real_fields_once(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "dominio_dados.json"
            source.write_text(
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
            rows = [
                ("INFORMATIVO", "example.invalid", "WHOIS / RDAP", "Registro do domínio: example.invalid", str(source)),
                (
                    "INFORMATIVO",
                    "example.invalid",
                    "DNS / IPs",
                    "DNS e IPs observados para example.invalid · 1 registros únicos",
                    str(source),
                ),
            ]
            batches = messages(rows, set())
            self.assertEqual(len(batches), 1)
            self.assertEqual(batches[0][1].count("Organização de teste"), 1)
            self.assertEqual(batches[0][1].count("192.0.2.1"), 1)

    def rows(self):
        return [
            ("INFORMATIVO", "example.invalid", "URLs", "https://example.invalid/page", "crawl.txt"),
            ("INFORMATIVO", "example.invalid", "URLs", "https://example.invalid/Other", "crawl.txt"),
            ("INFORMATIVO", "example.invalid", "APIs", "https://example.invalid/api/items · GET", "api.tsv"),
            ("MÉDIO", "example.invalid", "SQLi", "candidate", "scanner.txt"),
        ]

    def test_grouped_payloads_include_urls_apis_but_not_duplicate_backend_alerts(self):
        batches = messages(self.rows(), set())
        self.assertEqual(len(batches), 2)
        self.assertIn("URLs", batches[0][1])
        self.assertIn("APIs", batches[1][1])
        self.assertNotIn("SQLi", "\n".join(text for _, text in batches))

    def test_successes_persist_and_only_new_records_are_sent(self):
        with tempfile.TemporaryDirectory() as directory:
            sender = Mock(return_value=(True, "enviado"))
            self.assertEqual(send_collection(directory, self.rows(), "fixture-token", "fixture-chat", sender), (2, 0))
            self.assertEqual(send_collection(directory, self.rows(), "fixture-token", "fixture-chat", sender), (0, 0))
            self.assertEqual(sender.call_count, 2)
            rows = self.rows() + [
                ("INFORMATIVO", "example.invalid", "URLs", "https://example.invalid/new", "crawl.txt")
            ]
            self.assertEqual(send_collection(directory, rows, "fixture-token", "fixture-chat", sender), (1, 0))
            self.assertIn("/new", sender.call_args.args[2])
            self.assertNotIn("/page", sender.call_args.args[2])
            self.assertNotIn("fixture-token", (Path(directory) / ".telegram_coleta.json").read_text())

    def test_failure_remains_pending_and_long_values_respect_message_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            sender = Mock(return_value=(False, "HTTP 429"))
            self.assertEqual(send_collection(directory, self.rows(), "token", "chat", sender), (0, 2))
            sender.return_value = (True, "ok")
            self.assertEqual(send_collection(directory, self.rows(), "token", "chat", sender), (2, 0))
        row = ("INFORMATIVO", "example.invalid", "URLs", "https://example.invalid/" + ("a" * 8000), "crawl.txt")
        batches = messages([row], set())
        self.assertTrue(all(len(text) <= 3800 for _, text in batches))
        self.assertEqual(len({key for keys, _ in batches for key in keys}), 4)

    def test_url_case_is_preserved_for_distinct_paths(self):
        rows = [
            ("INFORMATIVO", "example.invalid", "URLs", url, "crawl.txt")
            for url in ("https://example.invalid/Page", "https://example.invalid/page")
        ]
        batches = messages(rows, set())
        self.assertEqual(len(batches[0][0]), 2)
