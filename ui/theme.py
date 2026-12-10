"""Paleta e estilos ttk."""

from tkinter import ttk

BG='#0d1117'
PANEL='#161b22'
PANEL2='#1c2129'
HOVER='#262c36'
BORDER='#21262d'
FG='#e6edf3'
MUTED='#8b949e'
ACCENT='#2f81f7'
GREEN='#3fb950'
RED='#f85149'
ORANGE='#d29922'
PURPLE='#a371f7'
PINK='#db61a2'
BLUE='#58a6ff'
ANON='#e3b341'

def aplicar(root, F):
    s=ttk.Style(root)
    if 'clam' in s.theme_names():
        s.theme_use('clam')
    s.configure('.', background=BG, foreground=FG, fieldbackground=PANEL2,
                bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, font=(F,10))
    s.configure('TFrame', background=BG)
    s.configure('TLabel', background=BG, foreground=FG, font=(F,10))
    s.configure('Muted.TLabel', foreground=MUTED)

    palette = {
        'TButton': ('#343940', '#484e57', '#25292f', '#292d33', '#aeb7c4'),
        'Start.TButton': ('#146437', '#187a43', '#104f2b', '#253e30', '#a2c4ae'),
        'Stop.TButton': ('#a52d38', '#bd3946', '#85242d', '#542e33', '#dfb6ba'),
    }
    for name, (background, active, pressed, disabled, muted) in palette.items():
        colors = [('disabled',disabled),('pressed',pressed),('active',active),('!disabled',background)]
        s.configure(name,background=background,foreground='#ffffff',borderwidth=1,
                    bordercolor='#747b84',lightcolor=background,darkcolor=background,
                    padding=(10,6),font=(F,9))
        s.map(name,background=colors,lightcolor=colors,darkcolor=colors,
              foreground=[('disabled',muted),('!disabled','#ffffff')],
              bordercolor=[('focus','#f1f5f9'),('!focus','#747b84')])

    s.configure('Help.TButton',padding=(2,0),font=(F,8),width=2)
    s.configure('ResultAlert.TButton',background='#d29922',foreground='#111111',
                bordercolor='#f6c453',lightcolor='#d29922',darkcolor='#d29922',
                padding=(10,6),font=(F,9,'bold'))
    s.map('ResultAlert.TButton',background=[('active','#efb43d'),('!disabled','#d29922')],
          foreground=[('!disabled','#111111')],lightcolor=[('!disabled','#d29922')],
          darkcolor=[('!disabled','#d29922')])
    s.configure('Toolbar.TButton',padding=(6,5),font=(F,9))
    for action in ('Start', 'Stop'):
        s.configure(f'Toolbar.{action}.TButton',padding=(6,5),font=(F,9,'bold'))
    s.configure('TEntry', fieldbackground=PANEL2, foreground=FG, insertcolor=ACCENT,
                bordercolor=BORDER, borderwidth=1, relief='flat', padding=7)
    s.map('TEntry', bordercolor=[('focus',ACCENT)])
    s.configure('TCombobox', fieldbackground=PANEL2, background=PANEL2, foreground=FG,
                arrowcolor=MUTED, bordercolor=BORDER, borderwidth=1, relief='flat', padding=6)
    s.map('TCombobox', fieldbackground=[('readonly',PANEL2)], bordercolor=[('focus',ACCENT)])
    root.option_add('*TCombobox*Listbox.background',PANEL)
    root.option_add('*TCombobox*Listbox.foreground',FG)
    root.option_add('*TCombobox*Listbox.selectBackground',ACCENT)
    s.configure('TCheckbutton', background=PANEL, foreground=FG, font=(F,9), focusthickness=0)
    s.map('TCheckbutton', background=[('active',PANEL)], foreground=[('disabled',MUTED)])

    s.configure('Treeview', background=PANEL, fieldbackground=PANEL, foreground=FG,
                borderwidth=0, relief='flat', rowheight=27, font=(F,10))
    s.configure('Treeview.Heading', background=PANEL, foreground=MUTED,
                borderwidth=0, relief='flat', font=(F,9,'bold'), padding=6)
    s.map('Treeview', background=[('selected','#1f6feb')], foreground=[('selected','#ffffff')])
    s.map('Treeview.Heading', background=[('active',PANEL)])
    s.configure('TProgressbar', background=ACCENT, troughcolor=PANEL2, borderwidth=0, thickness=8)
    s.configure('Vertical.TScrollbar', background=PANEL2, troughcolor=BG, arrowcolor=MUTED,
                borderwidth=0, relief='flat')
    s.configure('Horizontal.TScrollbar', background=PANEL2, troughcolor=BG, arrowcolor=MUTED, borderwidth=0)
    s.configure('TPanedwindow', background=BG)
