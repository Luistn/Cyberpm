"""In-app CTF handbook opened with F1."""
import re
import tkinter as tk
from tkinter.scrolledtext import ScrolledText

from ctf_command_reference import COMMAND_REFERENCE
from ctf_help import OFFLINE_CTF_GUIDE, OFFLINE_FLAG_SCRIPT, TOOL_GUIDES, with_tip
from system_clipboard import write_text


MANUAL = '''CYBERPM · MANUAL COMPLETO DA BANCADA CTF

ATALHOS
F1       Abrir este manual completo.

1. FLUXO GERAL
1) Abra CTF na barra lateral.
2) Em Abrir desafio, escolha Arquivo ou ZIP, Pasta ou Opções de importação.
3) Para um desafio baixado em ZIP, selecione o ZIP inteiro. Não precisa extrair antes: o CyberPM extrai o conteúdo para a pasta de importações e lista os arquivos.
4) A importação inicia a triagem local. O painel indica a ferramenta e exibe os comandos por etapas.
5) Roteiro da evidência abre as instruções do arquivo. Passos da análise mostra o que o CyberPM executou e de onde veio a possível flag.
6) Para trocar de arquivo, selecione outra evidência na janela de importação e clique em Usar arquivo na ferramenta.
7) Confira a resposta e a evidência no painel. Salvar saída… grava o resultado. Copie a flag completa, incluindo o prefixo e os delimitadores exigidos pelo desafio.

2. SELECIONE A FERRAMENTA PELA EVIDÊNCIA
PCAP/PCAPNG      Capturas: DNS, filtros ou conversa TCP; Wireshark para inspeção visual.
Texto Base64/hex Codificação: escolha a conversão e clique Converter.
Imagem/binário   Arquivos: assinatura, SHA-256, strings e metadados.
Log              Logs: filtro literal e agrupamento de eventos.
Serviço de rede  Portas: Nmap no host/portas do laboratório.
Aplicação web    Web e sessão: curl, cookie e operações de teste indicadas pelo desafio.

3. OS TRÊS PACOTES DESTE LABORATÓRIO

crazyx0r.zip · reversão do XOR dinâmico
1) Importe o ZIP inteiro; não extraia manualmente.
2) O CyberPM seleciona main.py e executa Resolver XOR crazyx0r automaticamente. Também pode clicar esse botão em CTF → Arquivos.
3) A ferramenta lê o código sem executá-lo, encontra a constante a e o Base64 de flag.txt e calcula candidatos para b e c.
4) Examine os candidatos destacados. Se nenhum formar a flag esperada, confirme que main.py e flag.txt são do mesmo pacote e abra Ver comando.
5) Não use apenas a operação XOR de um byte da aba Codificação: este desafio repete uma chave decimal derivada dos parâmetros.

turtles3crets.zip · imagem com dado oculto
1) Importe o ZIP inteiro. O CyberPM abre Tartaruga.jpg em CTF → Arquivos e mostra strings/metadados.
2) Confira a saída por uma linha Senha:; o botão Extrair dados da imagem procura essa senha automaticamente.
3) Se steghide não estiver instalado no Kali, aceite a instalação do sistema quando o CyberPM oferecer e autentique na janela do sistema. Depois a extração é repetida.
4) Se a extração terminar sem criar o arquivo .extraido, confira se o ZIP correto foi importado, se a senha foi lida inteira e se a saída do steghide informa dados incorporados.
5) Quando a extração gerar um arquivo, o CyberPM o seleciona e inspeciona automaticamente. Se o conteúdo for outro arquivo compactado, importe esse arquivo também e siga o mesmo fluxo.

broken.zip · análise do executável ELF
1) Importe o ZIP inteiro. O executável br0k3n é encaminhado para CTF → Arquivos; confira a assinatura ELF e as strings. O terminal interativo GDB abre automaticamente.
2) Se gdb não estiver instalado no Kali, aceite a instalação e autentique. O CyberPM abre o terminal depois que a instalação termina.
3) No terminal CTF, clique Executar (run). Quando o programa pedir a chave, digite qualquer texto de teste, como teste.
4) O breakpoint em strcmp mostra os dois argumentos; o terminal destaca a chave esperada. Clique Continuar para o programa revelar o resultado/flag.
5) Se a chave não for destacada, clique Ver argumentos de strcmp. Para depurar manualmente, digite comandos GDB na linha inferior.

4. QUANDO ALGO DER ERRADO
• ZIP não abre: tente novamente selecionando o ZIP original; confira o limite de extração (512 MiB padrão) e se o arquivo não está incompleto.
• Arquivo errado foi aberto: volte a Opções de importação, selecione o arquivo certo e clique Abrir evidência.
• Saída vazia ou sem flag: confira o arquivo selecionado, leia as mensagens do programa e compare os arquivos relacionados do pacote. Uma análise inicial pode mostrar só uma pista.
• Ferramenta ausente: no Kali/Debian, aceite a janela de instalação e autentique. A instalação automática requer apt-get e pkexec. Em outros sistemas, instale a ferramenta no ambiente que executa o CyberPM.
• Erro de senha/extração: confira espaços, símbolos e maiúsculas. Não remova pontuação da senha. Leia a mensagem completa do steghide antes de tentar de novo.
• Saída grande: role o painel ou use Salvar saída… e abra o arquivo salvo num editor.
5. SAÍDAS E DADOS
Flags CTF reconhecidas e candidatos do XOR aparecem destacados. Salvar saída… exporta o texto visível. Pacotes importados ficam em ~/.config/cyberpm/ctf-imports.
'''


JOHN_GUIDE = """John the Ripper · hashes locais

Quando usar
Use a seção John para interpretar um arquivo de hashes ou um resultado local de auditoria disponibilizado no laboratório. Confira no enunciado o formato do hash e o que deve ser entregue.

Comece pelo exemplo
1. Abra John no menu do CyberPM e clique em Carregar exemplo.
2. Observe o prefixo $6$ no dado fictício. Ele indica SHA-512 crypt.
3. Confira o campo Formato. Em branco, o John tenta detectar o formato. Se houver ambiguidade, confirme o formato informado pela atividade.
4. Leia o resultado com Mostrar resultado quando a atividade disponibilizar um resultado salvo. A senha do exemplo interno é caderno42. Use o formato de flag pedido no enunciado.

No terminal
command -v john
john --show HASHES.txt

O primeiro comando localiza o executável. O segundo consulta os resultados já salvos para o arquivo de hashes. Use Ver comando na janela do John para consultar os parâmetros da ferramenta no CyberPM.

Como interpretar a saída
• Hash não carregado — confirme o formato e confira se o arquivo contém todos os campos esperados.
• Resultado vazio — confira se o arquivo de hashes e o arquivo de resultados pertencem à mesma atividade.
• Forma de entrega — confira se a resposta pede a senha, o usuário ou a flag com prefixo e chaves.
"""


EXAM_GUIDE = r"""Antes da prova

Em Ferramentas locais → Conferir instalações, verifique os programas no PATH e
a cópia local do RockYou. Guarde o enunciado e os arquivos de evidência na VM.
Este roteiro abre no CyberPM sem IA ou internet.

1. Criptografia

Use Codificação para testar Base64 e hexadecimal quando o formato sugerir uma
dessas representações. Para uma cifra, procure o algoritmo e o modo no código
ou enunciado e confira os parâmetros fornecidos, como chave, IV, nonce e tag.
Para hashes, cole o valor em Codificação e clique em Identificar formato do hash.
O painel compara prefixos e comprimentos. Registre também a origem e o sal.
O comprimento pode sugerir formatos, mas vários algoritmos têm o mesmo tamanho.
Calcule SHA-256 de um arquivo local com sha256sum -- "evidencia.bin".

2. Análise de tráfego no Wireshark

Em Capturas, abra o PCAP fornecido, selecione HTTP, FTP ou Telnet e clique em
Ler com TShark. As colunas mostram quadro, índice tcp.stream, origem, destino
e portas. Selecione IP e portas para obter as tabelas de endpoints e conversações.
Em HTTP, compare método, URI e código de resposta. Em FTP, diferencie canal
de controle e canal de dados. Em Telnet, observe a ordem do diálogo.
Para ler a conversa, selecione Conversa TCP e informe o índice tcp.stream.
No Wireshark, a operação equivalente é Seguir → Fluxo TCP.
Em Estatísticas → Endpoints, veja IPv4 e IPv6. Em Estatísticas → Conversações,
abra TCP ou UDP para comparar endereços, portas e volume. Registre o número
do quadro ou fluxo junto da evidência. A aba Capturas tem exemplos de TShark.

3. Análise web

Em Web e sessão → Inspecionar HTML salvo, selecione o arquivo. O painel mostra
o código-fonte e lista links, recursos e formulários com seus métodos. Revise
também os scripts fornecidos para localizar rotas montadas dinamicamente.
Para SQLi, localize a entrada no código e confira se ela chega à consulta
por parâmetros vinculados ou concatenação de texto. Para IDOR, confira se o
servidor verifica o direito do usuário sobre o objeto em cada operação. Use
Revisar IDOR/BOLA para comparar duas respostas HTTP já salvas.
Interprete relatórios salvos de SQLmap revisando as conclusões e as evidências
do relatório. Abra o texto em Logs → Filtrar e agrupar. Em uma saída Nmap
fornecida, leia PORT, STATE e SERVICE para montar o inventário. Quando
VERSION estiver presente, registre o produto e a versão observados.

4. Privilégios

Na aba Escalada de privilégios, clique em Identidade e grupos do Kali para
ver os valores de id. Serviços em escuta no Kali mostra a saída de ss -lntup.
Se a VM da aula for outra, use as evidências fornecidas para aquela máquina.
Associe cada serviço ao processo e à versão registrada no material da aula. Cruze os resultados
com avisos de segurança salvos. Em relatórios do Metasploit (msfconsole)
fornecidos na aula, registre o serviço citado e a condição descrita.

5. Senhas e listas

John the Ripper verifica candidatas contra hashes. Use a aba de ferramentas
locais para abrir a janela John. Em Gerador de listas, use a lista personalizada
para combinar palavras e sufixos. Em Sequências, modelos e CSV, gere
intervalos numéricos ou modelos com posições variáveis. Por exemplo,
amostra-{a}{d} com o conjunto AB produz 20 linhas de amostra-A0 a amostra-B9.
RockYou é uma lista pronta, normalmente disponível no Kali como rockyou.txt
ou rockyou.txt.gz. Hydra testa autenticação em serviços. Em registros de teste
fornecidos, observe tentativas, falhas e bloqueios.

6. Captura da flag

Em Arquivos → Buscar flag.txt na pasta, selecione a pasta da evidência. O
painel procura o arquivo nas subpastas e mostra caminho, linha e flag.
Para repetir a verificação no terminal:
find . -type f -name flag.txt
grep -nE -- 'PMRJ[{][^{}[:space:]]+[}]' flag.txt
Se o arquivo estiver em uma subpasta, use o caminho mostrado pelo find.
Você também pode colar o texto em Colar enunciado para reconhecer a flag.
Entregue PMRJ{...} com o prefixo e as chaves.
"""


ELO_FRAGIL_MISSIONS = {
    '01 · O enigma de Fibonacci': (
        '1. Separe o criptograma hexadecimal do enunciado e converta os pares hexadecimais em bytes.\n'
        '2. Construa a sequência de Fibonacci até o maior termo que cabe em um byte. Confira se a convenção inicial usada corresponde à pista.\n'
        '3. Aplique XOR entre os bytes do criptograma e a sequência repetida. Confira se o texto tem o formato da flag e registre a convenção usada.'),
    '02 · Credenciais em trânsito': (
        '1. Importe o PCAP em Capturas e abra no Wireshark.\n'
        '2. Identifique as conversas POP3 registradas e siga o fluxo TCP para ler as mensagens em ordem.\n'
        '3. Registre o número do fluxo e o trecho da captura em que aparece a evidência.'),
    '03 · Além do que se vê': (
        '1. Abra o HTML salvo em Links e sitemaps e identifique os formulários e scripts.\n'
        '2. Revise o JavaScript salvo para identificar validações executadas no navegador.\n'
        '3. Leia a resposta HTTP já coletada em Arquivos e compare seus campos com a validação observada. Registre onde aparece a evidência.'),
    '04 · Segredos mal guardados': (
        '1. Reúna as respostas HTTP já coletadas e compare o status e as mensagens de erro.\n'
        '2. Registre se a resposta expõe detalhes do banco ou valores que parecem hashes.\n'
        '3. Confira o prefixo e o tamanho do valor em Arquivos e registre o trecho relevante.'),
    '05 · Identidade indevida': (
        '1. Abra Web e sessão → Revisar IDOR/BOLA.\n'
        '2. Carregue as duas respostas já coletadas para a mesma operação e o mesmo objeto.\n'
        '3. Compare os campos entregues a cada conta e registre se alguma informação aparece na resposta que deveria negar acesso.'),
    '06 · O repositório esquecido': (
        '1. Em Links e sitemaps, abra o HTML salvo e o sitemap XML publicado, se disponível.\n'
        '2. Procure referências aos documentos fiscais no resultado. Se já tiver a URL, consulte-a em Web e sessão com o domínio correto e, se necessário, o IP da VM.\n'
        '3. Revise o documento já coletado em Arquivos e registre a URL e o trecho que contém a evidência.'),
    '07 · Além das fronteiras da aplicação': (
        '1. Abra Privilégios e registre o usuário, os grupos e as permissões observadas.\n'
        '2. Revise o inventário Linux já coletado para identificar arquivos com capabilities.\n'
        '3. Compare as permissões com a função de cada arquivo e anote o desvio de privilégio mínimo.'),
    '08 · O segredo por trás do hash': (
        '1. Separe o hash fornecido ou já coletado e confira o formato em Arquivos.\n'
        '2. Identifique o identificador do algoritmo, o salt e os parâmetros quando presentes.\n'
        '3. Registre o arquivo de origem e o resultado da análise na ficha da missão.'),
    '09 · A previsibilidade do segredo': (
        '1. Reúna os registros de POP3S ou de autenticação já coletados.\n'
        '2. Em Logs, filtre pelo usuário da evidência e compare horários, falhas e sucessos.\n'
        '3. Confira nas mensagens já exportadas qual arquivo ou cabeçalho contém a evidência.'),
    '10 · A chave do elo final': (
        '1. Reúna o artefato cifrado e as pistas já registradas. Anote de qual missão veio cada item.\n'
        '2. Identifique o formato do artefato e os parâmetros criptográficos fornecidos no exercício.\n'
        '3. Revise localmente o material obtido e o tipo de chave descrito no roteiro. Registre a origem da evidência final.'),
}


def guide_sections():
    manual = re.split(r'^\d+\. ([^\n]+)\n', MANUAL, flags=re.MULTILINE)
    topics = dict(zip(manual[1::2], manual[2::2]))
    sections = {
        'Roteiro da prova offline': EXAM_GUIDE,
        'Primeiros passos': topics['FLUXO GERAL'].strip() + '\n\n' + topics['SELECIONE A FERRAMENTA PELA EVIDÊNCIA'].strip(),
        **{name: '\n\n'.join(guide) for name, guide in TOOL_GUIDES.items()},
        **ELO_FRAGIL_MISSIONS,
        'John the Ripper': JOHN_GUIDE,
        'Guia offline da aula': OFFLINE_CTF_GUIDE,
        'Exemplos de laboratório': topics['OS TRÊS PACOTES DESTE LABORATÓRIO'].strip(),
        'Script de busca de flags': OFFLINE_FLAG_SCRIPT,
        'Solução de problemas': topics['QUANDO ALGO DER ERRADO'].strip(),
        'Saídas e dados': topics['SAÍDAS E DADOS'].strip(),
    }

    for label, reference in COMMAND_REFERENCE.items():
        sections[label] += '\n\nComandos de terminal\n\n' + reference
    return sections


def open_ctf_manual(parent, section=None):
    root = parent.nametowidget('.')
    window = getattr(root, 'ctf_handbook', None)
    if window is not None and window.winfo_exists():
        if section is not None:
            window.select_section(section)
        window.lift()
        return window

    sections = guide_sections()
    labels = tuple(sections)
    black, panel = '#000000', '#101827'
    white, cyan, green, yellow = '#e6edf7', '#60d9ff', '#86efac', '#fde68a'
    window = root.ctf_handbook = tk.Toplevel(parent, background=black)
    window.title('CyberPM · Guia completo do CTF')
    window.geometry('1020x740')
    window.minsize(720, 520)

    tk.Label(window, text='Guia completo do CTF', fg=cyan, bg=black,
             font=('TkDefaultFont', 19, 'bold')).pack(anchor='w', padx=16, pady=(14, 10))
    body = tk.Frame(window, bg=black)
    body.pack(fill='both', expand=True, padx=16, pady=(0, 12))
    sidebar = tk.Frame(body, bg=panel)
    sidebar.pack(side='left', fill='y', padx=(0, 12))
    nav_scroll = tk.Scrollbar(sidebar)
    nav_scroll.pack(side='right', fill='y')
    navigation = tk.Listbox(sidebar, width=26, bg=panel, fg=white, selectbackground=cyan,
                            selectforeground=black, exportselection=False, relief='flat',
                            highlightthickness=0, yscrollcommand=nav_scroll.set,
                            font=('TkDefaultFont', 11))
    navigation.pack(side='left', fill='both', expand=True, padx=6, pady=6)
    nav_scroll.configure(command=navigation.yview)
    for label in labels:
        navigation.insert('end', label)
    for label in ('Guia offline da aula', 'Codificação', 'John the Ripper'):
        navigation.itemconfigure(labels.index(label), foreground=yellow)

    article = tk.Frame(body, bg=black)
    article.pack(fill='both', expand=True)
    title = tk.StringVar()
    tk.Label(article, textvariable=title, fg=yellow, bg=black,
             font=('TkDefaultFont', 15, 'bold')).pack(anchor='w', pady=(1, 8))
    text = ScrolledText(article, wrap='word', bg=black, fg=white, insertbackground=white,
                        selectbackground='#244e70', selectforeground=white, relief='flat',
                        highlightthickness=1, highlightbackground='#26364c',
                        font=('TkDefaultFont', 11), padx=12, pady=10, spacing3=4)
    text.pack(fill='both', expand=True)
    text.tag_configure('command', foreground=green, font=('TkFixedFont', 10))
    text.tag_configure('heading', foreground=cyan, font=('TkDefaultFont', 11, 'bold'))
    command_pattern = re.compile(r'^(?:file|sha256sum|exiftool|tshark|wireshark|capinfos|ip|ss|cat|xxd|strings|'
        r'readelf|pdftotext|unzip|head|grep|sed|id|stat|namei|ls|rg|printf|python3|john|'
        r'command -v|sudo)(?:\s|$)')

    def display(label):
        title.set(label)
        lines = sections[label].splitlines()
        text.configure(state='normal')
        text.delete('1.0', 'end')
        for index, line in enumerate(lines):
            tag = None
            if label == 'Script de busca de flags' or command_pattern.match(line):
                tag = 'command'
            elif line and len(line) < 65 and (index == 0 or not lines[index - 1]) and not line.startswith(('•', '1.')):
                tag = 'heading'
            text.insert('end', line + '\n', tag or ())
        text.configure(state='disabled')
        text.yview_moveto(0)
        status.set('')

    def select_section(label):
        index = labels.index(label) if label in sections else 0
        navigation.selection_clear(0, 'end')
        navigation.selection_set(index)
        navigation.activate(index)
        navigation.see(index)
        display(labels[index])

    def select_from_menu(_event):
        selection = navigation.curselection()
        if selection:
            display(labels[selection[0]])

    def copy_section():
        try:
            write_text(window, sections[title.get()])
        except (OSError, tk.TclError) as exc:
            status.set(str(exc))
        else:
            status.set('Seção copiada.')

    footer = tk.Frame(article, bg=black)
    footer.pack(fill='x', pady=(8, 0))
    with_tip(tk.Button(footer, text='Copiar seção', command=copy_section, bg=green, fg=black,
              activebackground='#bbf7d0', relief='flat', padx=10, pady=4), 'Copia a seção aberta do manual para a área de transferência.').pack(side='left')
    status = tk.StringVar()
    tk.Label(footer, textvariable=status, bg=black, fg=green).pack(side='left', padx=8)
    window.select_section = select_section
    navigation.bind('<<ListboxSelect>>', select_from_menu)
    select_section(section)
    window.focus_set()
    return window
