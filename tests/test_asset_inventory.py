import json
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from tkinter import ttk

from asset_inventory import load_assets
from ui.asset_inventory import open_asset_inventory


class AssetInventoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        recon = self.root/'example.test_20261202T120000Z_123'/'01_recon'
        recon.mkdir(parents=True)
        (recon/'dominio_dados.json').write_text(json.dumps({
            'alvo': 'example.test',
            'campos': {'DNS A': '192.0.2.5', 'DNS AAAA': '2001:db8::5'},
        }))
        (recon/'subs.txt').write_text('api.example.test\nunrelated.test\n')
        (recon/'subfinder.txt').write_text('api.example.test\n')
        run = self.root/'api.example.test_20261202T130000Z_124'
        run.mkdir()
        self.report = run/'relatorio.html'
        self.report.write_text('<p>Relatório de exemplo</p>')
        self.assets = load_assets((self.root,))

    def test_merge_assets_and_associate_only_observed_dns(self):
        self.assertEqual(set(self.assets), {'192.0.2.5', '2001:db8::5', 'example.test', 'api.example.test'})
        self.assertEqual(self.assets['192.0.2.5'].related, {'example.test'})
        self.assertEqual(self.assets['example.test'].related, {'192.0.2.5', '2001:db8::5'})
        self.assertEqual(self.assets['api.example.test'].sources, {'Fase 1', 'Subfinder', 'Alvo da análise'})
        self.assertIn(self.report, self.assets['api.example.test'].reports)

    def test_review_persists_and_opens_saved_report(self):
        try:
            app = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(str(exc))
        self.addCleanup(app.destroy)
        opened = []
        database = self.root/'reviews.sqlite3'

        def descendants(widget):
            for child in widget.winfo_children():
                yield child
                yield from descendants(child)

        def select_asset():
            open_asset_inventory(app, self.assets, database, opened.append)
            window = app.winfo_children()[0]
            tree = next(child for child in descendants(window) if isinstance(child, ttk.Treeview))
            tree.selection_set('api.example.test')
            app.update()
            return window, tree

        window, _ = select_asset()
        controls = {child.cget('text'): child for child in descendants(window)
                    if isinstance(child, (ttk.Button, ttk.Checkbutton))}
        controls['Marcar em escopo'].invoke()
        controls['Marcar revisado'].invoke()
        controls['Abrir análise salva'].invoke()
        self.assertEqual(opened, [self.report])
        window.destroy()
        window, tree = select_asset()
        self.assertEqual(tree.set('api.example.test', 'status'), 'Revisado')
        scope = next(child for child in descendants(window) if isinstance(child, ttk.Checkbutton))
        self.assertTrue(scope.instate(['selected']))
