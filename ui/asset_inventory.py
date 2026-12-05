"""Local review panel for previously collected assets."""
import sqlite3
import tkinter as tk
from contextlib import closing
from datetime import datetime
from tkinter import messagebox, ttk


def open_asset_inventory(parent, assets, database, launch_report):
    def connect():
        database.parent.mkdir(parents=True, exist_ok=True)
        return closing(sqlite3.connect(database))

    def create_table(db):
        db.execute('CREATE TABLE IF NOT EXISTS reviews '
                   '(asset TEXT PRIMARY KEY, in_scope INTEGER NOT NULL, reviewed_at TEXT)')

    try:
        with connect() as db, db:
            create_table(db)
            reviews = {name: (scope, reviewed) for name, scope, reviewed in
                       db.execute('SELECT asset, in_scope, reviewed_at FROM reviews')}
    except (OSError, sqlite3.Error) as exc:
        messagebox.showwarning('Inventário de ativos', str(exc), parent=parent)
        return

    window = tk.Toplevel(parent)
    window.title('Inventário de IPs e subdomínios')
    window.geometry('920x580')
    window.minsize(650, 430)
    window.columnconfigure(0, weight=1)
    window.rowconfigure(1, weight=1)

    toolbar = ttk.Frame(window, padding=12)
    toolbar.grid(row=0, column=0, sticky='ew')
    toolbar.columnconfigure(1, weight=1)
    ttk.Label(toolbar, text='Buscar ativo, IP ou origem').grid(row=0, column=0, padx=(0, 8))
    query = tk.StringVar(window)
    search = ttk.Entry(toolbar, textvariable=query)
    search.grid(row=0, column=1, sticky='ew')

    listing = ttk.Frame(window, padding=(12, 0))
    listing.grid(row=1, column=0, sticky='nsew')
    listing.columnconfigure(0, weight=1)
    listing.rowconfigure(0, weight=1)
    tree = ttk.Treeview(listing, columns=('asset', 'type', 'status', 'seen'),
                        show='headings', selectmode='browse')
    tree.grid(row=0, column=0, sticky='nsew')
    scroll = ttk.Scrollbar(listing, orient='vertical', command=tree.yview)
    scroll.grid(row=0, column=1, sticky='ns')
    tree.configure(yscrollcommand=scroll.set)
    for key, title, width in (('asset', 'Ativo', 270), ('type', 'Tipo', 55),
                              ('status', 'Estado', 125), ('seen', 'Última evidência', 145)):
        tree.heading(key, text=title)
        tree.column(key, width=width, stretch=key == 'asset')

    details = ttk.Frame(window, padding=12)
    details.grid(row=2, column=0, sticky='ew')
    details.columnconfigure(0, weight=1)
    summary = tk.StringVar(window)
    ttk.Label(details, textvariable=summary, wraplength=620).grid(row=0, column=0, columnspan=3, sticky='w')
    scope = tk.BooleanVar(window)
    report_choice = ttk.Combobox(details, state='readonly', width=29)
    report_paths = []

    def selected():
        selection = tree.selection()
        return assets.get(selection[0]) if selection else None

    def format_date(timestamp):
        return datetime.fromtimestamp(timestamp).strftime('%d/%m/%Y %H:%M')

    def show_details(_event=None):
        asset = selected()
        report_paths.clear()
        if asset is None:
            summary.set('Selecione um ativo.' if assets else 'Nenhuma evidência de ativos encontrada nas análises salvas.')
            scope.set(False)
        else:
            in_scope, reviewed = reviews.get(asset.name, (False, None))
            scope.set(bool(in_scope))
            lines = ['Origem · ' + ', '.join(sorted(asset.sources))]
            if asset.related:
                lines.append('Associados · ' + ', '.join(sorted(asset.related)))
            if reviewed:
                lines.append('Revisado em ' + reviewed)
            summary.set('\n'.join(lines))
            report_paths.extend(sorted(asset.reports, key=asset.reports.get, reverse=True))
        report_choice.configure(values=[f'{format_date(asset.reports[path])} · {index}'
                                        for index, path in enumerate(report_paths, 1)])
        if report_paths:
            report_choice.current(0)
        else:
            report_choice.set('')
        scope_button.state(['!disabled'] if asset else ['disabled'])
        review_button.state(['!disabled'] if asset else ['disabled'])
        open_button.state(['!disabled'] if report_paths else ['disabled'])

    def render(*_args):
        previous = selected()
        tree.delete(*tree.get_children())
        term = query.get().strip().casefold()
        for name, asset in sorted(assets.items()):
            if term and not any(term in value.casefold() for value in
                                (name, *asset.related, *asset.sources)):
                continue
            in_scope, reviewed = reviews.get(name, (False, None))
            status = 'Revisado' if reviewed else 'Em escopo' if in_scope else 'Descoberto'
            tree.insert('', 'end', iid=name, values=(name, asset.kind, status, format_date(asset.last_seen)))
        if previous and tree.exists(previous.name):
            tree.selection_set(previous.name)
        show_details()

    def save_review(mark_reviewed=False):
        asset = selected()
        if asset is None:
            return
        _, reviewed = reviews.get(asset.name, (False, None))
        if mark_reviewed:
            reviewed = format_date(datetime.now().timestamp())
        try:
            with connect() as db, db:
                create_table(db)
                if mark_reviewed:
                    db.execute(
                        'INSERT INTO reviews VALUES (?, ?, ?) ON CONFLICT(asset) '
                        'DO UPDATE SET reviewed_at=excluded.reviewed_at',
                        (asset.name, int(scope.get()), reviewed),
                    )
                else:
                    db.execute(
                        'INSERT INTO reviews VALUES (?, ?, NULL) ON CONFLICT(asset) '
                        'DO UPDATE SET in_scope=excluded.in_scope',
                        (asset.name, int(scope.get())),
                    )
                reviews[asset.name] = db.execute(
                    'SELECT in_scope, reviewed_at FROM reviews WHERE asset=?', (asset.name,)
                ).fetchone()
        except (OSError, sqlite3.Error) as exc:
            messagebox.showwarning('Inventário de ativos', str(exc), parent=window)
        render()

    def open_report():
        index = report_choice.current()
        if 0 <= index < len(report_paths):
            report = report_paths[index]
            if report.is_file():
                launch_report(report)
            else:
                messagebox.showinfo('Relatório', 'O arquivo salvo foi movido ou removido.', parent=window)

    scope_button = ttk.Checkbutton(details, text='Marcar em escopo', variable=scope, command=save_review)
    scope_button.grid(row=1, column=0, sticky='w', pady=8)
    review_button = ttk.Button(details, text='Marcar revisado', command=lambda: save_review(True))
    review_button.grid(row=1, column=1, padx=8)
    report_choice.grid(row=2, column=1, padx=8)
    open_button = ttk.Button(details, text='Abrir análise salva', command=open_report)
    open_button.grid(row=2, column=2)
    tree.bind('<<TreeviewSelect>>', show_details)
    query.trace_add('write', render)
    render()
    search.focus_set()
