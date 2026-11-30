"""Componentes compartilhados da janela."""

import tkinter as tk
from tkinter import messagebox, ttk

from .theme import BG, BORDER, FG, PANEL

def card(parent, title, color, font, pady=(0, 12)):
    outer=tk.Frame(parent,bg=BG)
    outer.pack(fill='x',pady=pady)
    box=tk.Frame(outer,bg=PANEL,highlightthickness=1,highlightbackground=BORDER)
    box.pack(fill='both',expand=True)
    head=tk.Frame(box,bg=PANEL)
    head.pack(fill='x',padx=15,pady=(13,7))
    tk.Frame(head,bg=color,width=4,height=15).pack(side='left',padx=(0,9))
    tk.Label(head,text=title,bg=PANEL,fg=FG,font=(font,10,'bold')).pack(side='left')
    descriptions={
      'ALVO':'Informe apenas domínios e aplicações dentro do escopo autorizado. Selecione o modo de auditoria.',
      'AÇÕES':'Inicia, interrompe e acompanha as fases, evidências e relatórios da auditoria.',
      'ANONIMATO · IP & MAC':'Exibe dados de rede e oferece operações locais. Alterar MAC não garante anonimato.',
      'FORÇA BRUTA':'Testes repetidos de credenciais podem bloquear contas. Não são iniciados automaticamente e exigem autorização específica.',
      'AUTENTICAÇÃO':'HTTP Basic, Bearer e Cookie usam credenciais de uma conta autorizada. Login por formulário requer integração específica.',
      'TELEGRAM':'Configura notificações e envio de relatórios. Não publique token ou relatórios sensíveis.',
      'PROGRESSO':'Mostra o andamento das fases selecionadas.',
      'FASES':'Apresenta o status de cada etapa; clique em uma fase para consultar detalhes.',
      'ACHADOS':'Indícios de segurança exigem validação manual antes de serem tratados como vulnerabilidades.',
      'LOG':'Registra mensagens e erros do processamento.',
    }
    ttk.Button(head,text='?',width=2,style='Help.TButton',command=lambda t=title:messagebox.showinfo('Ajuda — '+t,descriptions.get(t,'Consulte o log e a documentação para detalhes desta seção.'))).pack(side='right')
    inner=tk.Frame(box,bg=PANEL)
    inner.pack(fill='both',expand=True,padx=15,pady=(0,13))
    return inner

def scrollcol(parent):
    c=tk.Canvas(parent,highlightthickness=0,bg=BG)
    sb=ttk.Scrollbar(parent,orient='vertical',command=c.yview)
    c.configure(yscrollcommand=sb.set)
    sb.pack(side='right',fill='y')
    c.pack(side='left',fill='both',expand=True)
    i=tk.Frame(c,bg=BG)
    w=c.create_window((0,0),window=i,anchor='nw')
    i.bind('<Configure>',lambda e:c.configure(scrollregion=c.bbox('all')))
    c.bind('<Configure>',lambda e:c.itemconfigure(w,width=e.width))
    return i
