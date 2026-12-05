"""CTF interface for reviewing local evidence."""
from concurrent.futures import Future
from pathlib import Path
from threading import Event, Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from ctf_autosolve import format_report, run_pipeline
from ctf_examples import NETWORK_EXERCISES, READING_EXERCISES
from ctf_tools import analyze_ctf_text


class OfflineCtfWindow(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title('CTF · análise e estudos')
        self.geometry('850x620')
        self.stop = Event()
        self.poll_id = None
        self.bind('<Destroy>', self.on_destroy)

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill='both', expand=True)
        content = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(content, text='Análise')
        self.analysis_tab = content
        study = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(study, text='Estudos')
        self.study_tab = study
        self.build_study_tab(study)
        actions = ttk.Frame(content)
        actions.pack(fill='x', pady=(0, 8))
        self.buttons = []
        for label, command in (
            ('Arquivo ou ZIP…', self.choose_file),
            ('Pasta…', self.choose_folder),
            ('Analisar texto', self.analyze_text),
        ):
            button = ttk.Button(actions, text=label, command=command)
            button.pack(side='left', padx=(0, 6))
            self.buttons.append(button)
        ttk.Button(actions, text='Salvar relatório…', command=self.save).pack(side='right')

        ttk.Label(content, text='Enunciado ou texto da evidência').pack(anchor='w')
        self.input = ScrolledText(content, height=5, wrap='word')
        self.input.pack(fill='x', pady=(0, 8))
        self.status = tk.StringVar(value='Selecione uma evidência local ou cole um texto.')
        ttk.Label(content, textvariable=self.status).pack(anchor='w')
        self.output = ScrolledText(content, state='disabled', wrap='word')
        self.output.pack(fill='both', expand=True)

    def build_study_tab(self, parent):
        self.exercises = {
            'Base64': (
                'Decodifique Q1RGe2N0Zl9lc3R1ZG99 e encontre a flag.',
                'A decodificação em Base64 produz CTF{ctf_estudo}.',
                None,
            ),
            **{
                title: (question, answer, 'trafego.pcap')
                for title, (_, question, answer) in NETWORK_EXERCISES.items()
            },
            **{
                title: (reading.rsplit('\n\n', 1)[0], reading.rsplit('\n\n', 1)[-1], None)
                for group in READING_EXERCISES.values()
                for title, reading in group.items()
            },
        }
        self.exercise = ttk.Combobox(parent, values=tuple(self.exercises), state='readonly')
        self.exercise.pack(fill='x', pady=(0, 8))
        self.exercise.bind('<<ComboboxSelected>>', self.show_exercise)
        self.exercise_text = ScrolledText(parent, height=16, wrap='word', state='disabled')
        self.exercise_text.pack(fill='both', expand=True)
        actions = ttk.Frame(parent)
        actions.pack(fill='x', pady=(8, 0))
        self.sample_button = ttk.Button(actions, text='Analisar captura de exemplo', command=self.analyze_sample)
        self.sample_button.pack(side='left', padx=(0, 6))
        ttk.Button(actions, text='Ver resposta', command=lambda: self.show_exercise(answer=True)).pack(side='left')
        self.exercise.current(0)
        self.show_exercise()

    def show_exercise(self, _event=None, *, answer=False):
        question, solution, sample = self.exercises[self.exercise.get()]
        self.exercise_text.configure(state='normal')
        self.exercise_text.delete('1.0', 'end')
        self.exercise_text.insert('1.0', question)
        if answer:
            self.exercise_text.insert('end', '\n\n' + solution)
        self.exercise_text.configure(state='disabled')
        self.sample_button.configure(state='normal' if sample else 'disabled')

    def analyze_sample(self):
        _, _, sample = self.exercises[self.exercise.get()]
        if sample:
            self.tabs.select(self.analysis_tab)
            self.analyze_path(Path(__file__).resolve().parent / 'assets' / 'ctf' / sample)

    def choose_file(self):
        path = filedialog.askopenfilename(parent=self)
        if path:
            self.analyze_path(path)

    def choose_folder(self):
        path = filedialog.askdirectory(parent=self, mustexist=True)
        if path:
            self.analyze_path(path)

    def analyze_path(self, path):
        self.run_analysis(lambda: format_report(run_pipeline(path, stop=self.stop)))

    def analyze_text(self):
        value = self.input.get('1.0', 'end-1c')
        self.run_analysis(lambda: analyze_ctf_text(value))

    def run_analysis(self, action):
        if self.poll_id is not None:
            return
        future = Future()
        for button in self.buttons:
            button.configure(state='disabled')
        self.status.set('Analisando evidência…')

        def work():
            try:
                future.set_result(action())
            except Exception as exc:
                future.set_exception(exc)

        Thread(target=work, daemon=True).start()
        self.poll_id = self.after(50, self.finish_analysis, future)

    def finish_analysis(self, future):
        if not future.done():
            self.poll_id = self.after(50, self.finish_analysis, future)
            return
        self.poll_id = None
        for button in self.buttons:
            button.configure(state='normal')
        try:
            report = future.result()
        except Exception as exc:
            self.status.set(f'Falha na análise: {exc}')
            return
        self.output.configure(state='normal')
        self.output.delete('1.0', 'end')
        self.output.insert('1.0', report)
        self.output.configure(state='disabled')
        self.status.set('Análise concluída.')

    def save(self):
        report = self.output.get('1.0', 'end-1c')
        if not report:
            self.status.set('Analise uma evidência antes de salvar.')
            return
        path = filedialog.asksaveasfilename(parent=self, defaultextension='.txt')
        if path:
            try:
                Path(path).write_text(report, encoding='utf-8')
            except OSError as exc:
                messagebox.showerror('Salvar relatório', str(exc), parent=self)

    def on_destroy(self, event):
        if event.widget is self:
            self.stop.set()
            if self.poll_id is not None:
                self.after_cancel(self.poll_id)
