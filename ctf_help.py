"""Tool descriptions, classroom instructions and copyable terminal examples."""
import inspect
import shlex
import tkinter as tk
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText

from ctf_tools import generate_wordlist, local_file, log_report, save_wordlist
from system_clipboard import write_text


ENCODING_GUIDE = """Como identificar a operação

Comece pelo enunciado. Procure o nome da operação, a chave ou semente, o formato dos dados e qualquer trecho conhecido da mensagem. Depois confira se a saída faz sentido no contexto do desafio.

Base64
Letras, números e, em algumas variantes, os símbolos + e /. Pode terminar em = ou ==. Por exemplo, Q1RGe21hcGF9 decodifica para CTF{mapa}. Em Codificação, cole só a mensagem, selecione Base64 → texto e clique em Converter.
printf '%s' 'Q1RGe21hcGF9' | base64 -d

Hexadecimal
Pares de dígitos de 0 a 9 e letras de A a F. Podem aparecer juntos ou separados por espaços. Por exemplo, 43 54 46 7b começa com CTF{. Selecione Hexadecimal → texto e confira se os bytes viram texto legível.
printf '%s' '43 54 46 7b' | xxd -r -p

XOR de um byte
Use quando o enunciado indicar XOR com uma chave de um byte, como 2a. Cole os bytes em hexadecimal, informe a chave e escolha XOR de um byte. Se você souber o início do texto, como CTF{, escolha Descobrir chave XOR e informe o prefixo. No exemplo, 69 XOR 43 dá 2a. A operação pressupõe a mesma chave em todos os bytes.

XOR Fibonacci
Escolha Exemplo do desafio Fibonacci e clique em Converter. Para outra pista com a mesma regra, cole o criptograma em hexadecimal e selecione XOR Fibonacci. A operação começa em 1, 1, termina em 233 porque 377 excede um byte e repete esses termos até o fim do criptograma.

AES-CBC com IV numérico
Use a seção AES-CBC para o exercício que fornece uma semente, os primeiros 16 bytes conhecidos em UTF-8, o criptograma em hexadecimal e a regra de chave SHA-1 truncada a 16 bytes. Cole os três valores nos campos e clique em Decifrar AES-CBC. A ferramenta calcula o IV numérico diretamente, remove o preenchimento PKCS#7 e mostra o código secreto e a mensagem.
Script e comando abre a versão para terminal. Com python3-cryptography instalado, execute na pasta do CyberPM:
python3 ctf_aes_cbc.py 'SEMENTE' 'TEXTO_INICIAL' 'CRIPTOGRAMA_HEX'

Outros modos AES · chave fornecida
Abra Modos AES e exemplos. Escolha o modo indicado no exercício, clique em Carregar exemplo e depois em Decifrar para praticar. AES-128, AES-192 e AES-256 indicam tamanho de chave. ECB, CBC e os outros nomes indicam como os blocos são processados.

• ECB usa a chave e blocos completos, sem IV. Marque PKCS#7 somente se o enunciado indicar esse preenchimento.
• CBC usa um IV de 16 bytes e blocos completos. Confira se o exercício usa PKCS#7 ou dados já alinhados.
• CTR usa um bloco contador inicial de 16 bytes, na forma exata indicada pelo exercício.
• CFB, CFB8 e OFB usam IV de 16 bytes. CFB8 usa segmentos de 8 bits. Confira o tamanho do segmento quando o código especificar CFB.
• XTS usa duas chaves AES concatenadas e um tweak de 16 bytes. É comum em exercícios de setores de disco.
• GCM, CCM, OCB e GCM-SIV usam nonce e tag. Se houver AAD, inclua os bytes exatos. O formulário aceita a tag separada ou no fim do criptograma. O exemplo usa tags de 16 bytes.
• SIV usa a tag no início do criptograma. Informe o AAD se houver e deixe o campo IV vazio. Se o enunciado usar vários campos autenticados, confira a API original.

Identificação pelo código ou enunciado
Cole o código que cria a cifra ou o enunciado para identificar o modo automaticamente. Se digitar o texto, clique em Identificar modo. O CyberPM procura nomes como modes.CBC, AES.MODE_CTR, AESGCM e AES.MODE_CCM, sem executar o código. Se houver só um modo citado, o painel o seleciona. Se houver mais de um, a saída lista as possibilidades. Se o código usar outro modo, siga a biblioteca e o formato indicados pelo exercício. O suporte a alguns modos depende da versão do cryptography e do OpenSSL.

Identifique o formato antes da cifra
Base64 e hexadecimal representam bytes. Uma sequência em hexadecimal pode ser o próprio criptograma AES. O formato e o tamanho, por si só, são insuficientes para identificar a cifra. Se a conversão resultar em dados binários, volte ao enunciado e procure as pistas de algoritmo, chave ou modo.

Texto → Base64 e Texto → hexadecimal fazem a conversão inversa. Carregar exemplo usa a operação selecionada. Ver comando gera um script para repetir a conversão no terminal.
"""


OFFLINE_CTF_GUIDE = r"""Antes da aula

Abra a VM entregue pelo professor no VirtualBox e crie um snapshot. Se houver duas VMs na mesma rede interna, use o mesmo nome de rede nas duas e siga o endereçamento informado na aula. Salve os enunciados e arquivos de apoio no Kali e confira se as ferramentas de que você precisa já estão instaladas.

Durante a aula

1. Em Abrir desafio, selecione o ZIP ou a pasta. Leia o enunciado e encaminhe a evidência à aba correspondente. Para uma pista copiada, use Colar enunciado.
2. Em Arquivos, confira assinatura, SHA-256 e texto imprimível. Use ExifTool para metadados. Em Capturas, use TShark para ler consultas DNS e conversas TCP de um PCAP. Em Logs, filtre pelo termo indicado no enunciado. Em Codificação, abra texto em Base64 ou hexadecimal.
3. John the Ripper fica em Ferramentas locais, nos atalhos do CyberPM. Ao revisar o resultado de uma atividade do professor, registre o formato informado e confira o que o enunciado pede como resposta. Se o resultado trouxer uma flag, cole o trecho em Colar enunciado para reconhecê-la.
4. Quando aparecer PMRJ{...} em Resultados, confira o trecho original e copie a flag inteira, incluindo PMRJ e as chaves. Use a entrega indicada no enunciado. Salvar saída exporta a evidência em TXT.

No terminal do Kali

Confira o tipo e a integridade de um arquivo:
file -- "evidencia.bin"
sha256sum -- "evidencia.bin"

Liste metadados de uma imagem:
exiftool -G1 -a -s -- "imagem.png"

Leia as consultas DNS de uma captura salva:
tshark -r "captura.pcapng" -Y dns.qry.name -T fields -e dns.qry.name

Procure flags em uma saída em texto:
grep -nE 'PME?RJ\{[^{}[:space:]]+\}' -- "resultado.txt"

No Guia completo do CTF, abra Script de busca de flags e copie o código para buscar em vários arquivos sem depender do ripgrep.

""" + ENCODING_GUIDE

OFFLINE_FLAG_SCRIPT = r'''"""Uso: python3 buscar_flags.py resultado.txt log.txt"""
import argparse
import re
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description="Busca flags PMRJ e PMERJ em arquivos de texto.")
    parser.add_argument("arquivos", nargs="+", type=Path)
    args = parser.parse_args()
    found = False
    pattern = re.compile(r"\bPME?RJ\{[^{}\s]{1,150}\}")
    for path in args.arquivos:
        try:
            with path.open(encoding="utf-8", errors="replace") as source:
                for number, line in enumerate(source, start=1):
                    for match in pattern.finditer(line):
                        print(f"{path}:{number}: {match.group()}")
                        found = True
        except OSError as error:
            parser.exit(2, f"{path}: {error}\n")
    return 0 if found else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


TOOL_GUIDES = {
    'Rede': (
        'TShark · análise de tráfego salvo de ARP, DHCP, DNS, HTTP, TCP e correio.',
        '1. Abra um PCAP ou PCAPNG e comece pela Visão geral.\n'
        '2. Com a captura preenchida, selecione o protocolo para filtrar. '
        'O filtro também é aplicado ao clicar em Wireshark.\n'
        '3. Abra Capturas para reconstruir uma conversa TCP ou usar outro filtro.\n'
        '4. Registre o quadro e o campo que sustentam a resposta.\n'
        '5. Em Praticar com exemplos, escolha Mapa da captura, Nomes consultados no DNS, '
        'Conexão TCP ao servidor ou Requisição e resposta HTTP. Ao selecionar, a análise roda e mostra a pergunta, a resposta esperada e os quadros.\n'
        '6. VMs ligadas no VirtualBox consulta o inventário quando o CyberPM roda no hospedeiro. '
        'Se estiver no Kali convidado, veja o comando para o Windows no resultado e confirme o IP no console do Ubuntu.'),

    'Escalada de privilégios': (
        'Revise identidade, grupos e permissões no Linux e registre se correspondem à regra da aula.',
        '1. Abra o exemplo 0640 e compare com 0666. Em 0640, o dono lê e escreve, o grupo só lê e outros ficam sem acesso pelo modo. Em 0666, os três grupos podem ler e escrever.\n'
        '2. Clique em Identidade e grupos do Kali. Na saída de id, uid é seu usuário, gid é o grupo principal e groups lista os grupos da sessão.\n'
        '3. Informe um arquivo no campo Arquivo ou pasta do Kali e clique em Conferir permissões. Compare o modo, o dono e o grupo com a regra esperada.\n'
        '4. Para revisar a VM Ubuntu, abra o console dela e rode id e stat -- CAMINHO no arquivo da atividade. '
        'Serviços em escuta no Kali lista portas locais, quando isso for relevante para a ficha.\n'
        '5. Na ficha, registre a regra esperada, o modo observado e qual acesso ficou diferente. Clique em Salvar ficha…'),
    'Correio e TLS': (
        'Revise uma captura salva para identificar quadros de correio em claro e negociações TLS.',
        '1. Clique em Exemplo de correio e TLS para ver como ler o número do quadro, o fluxo TCP, as portas e o tipo de handshake.\n'
        '2. Selecione um PCAP e clique em Ler metadados do correio. A leitura considera até os 100.000 primeiros quadros e as portas usuais de SMTP, POP3 e IMAP.\n'
        '3. Agrupe os retornos pelo campo tcp.stream. Quadros SMTP, POP ou IMAP podem aparecer antes de uma negociação TLS no mesmo fluxo.\n'
        '4. Se houver suspeita de intermediário, compare o nome e o certificado do serviço com uma referência confiável. Uma conexão TLS observada confirma a negociação, e a identidade do servidor requer validação separada.'),
    'Capturas': (
        'TShark / Wireshark · análise de arquivos PCAP e PCAPNG.',
        'Use quando a missão entregar uma captura de rede.\n\n'
        '1. Baixe e extraia o arquivo do desafio no Kali. Clique em Selecionar e escolha o .pcap. '
        'Para treinar primeiro, clique em Carregar exemplo.\n'
        '2. Para Rastro no DNS, escolha Consultas DNS e clique em Ler com TShark. '
        'Leia os nomes consultados e procure o domínio mencionado na história.\n'
        '3. Para Conversa interceptada, escolha Conversa TCP, índice 0, e execute. '
        'Procure a resposta HTTP e leia o texto depois dos cabeçalhos. '
        'Se a captura tiver outras conversas, consulte os índices no Wireshark.\n'
        '4. Resumo filtrado aceita expressões como http, dns ou tcp.stream == 0. '
        'O filtro escolhe quais pacotes mostrar.\n'
        '5. Copie a evidência solicitada, monte CTF{resposta} e envie no site do CTF. '
        'Ver comando / código mostra as opções para repetir a leitura pelo terminal.\n'
        'Escolha HTTP, FTP ou Telnet para listar quadros desse protocolo. Copie tcp.stream '
        'para Conversa TCP. Use IP e portas para listar endpoints IPv4/IPv6 e conversações TCP/UDP.'),
    'Codificação': (
        'Base64, hexadecimal, XOR de um byte e AES-CBC com IV numérico.',
        ENCODING_GUIDE + '\nCole um hash e clique em Identificar formato do hash. '
        'O painel usa o prefixo ou o comprimento hexadecimal para sugerir formatos compatíveis.'),
    'Arquivos': (
        'Python 3 para assinatura, SHA-256 e strings; ExifTool para metadados.',
        'Use quando a missão entregar uma imagem, um .bin ou outro arquivo.\n\n'
        '1. Baixe o arquivo e clique em Selecionar. No exemplo, é usado um PNG com um comentário.\n'
        '2. Clique em Assinatura, hash e strings. O resumo mostra formato identificado, tamanho, '
        'primeiros bytes e o SHA-256 completo. A assinatura ajuda a reconhecer um arquivo mesmo com extensão trocada.\n'
        '3. Leia os trechos de texto e procure o termo da missão ou CTF{. '
        'A lista de strings é uma amostra dos primeiros 2 MB.\n'
        '4. Clique em Metadados ExifTool para ver campos como Comment e datas, quando presentes. '
        'No desafio Além do texto visível, a flag está no comentário PNG.\n'
        '5. Para Cabeçalho suspeito, selecione resposta.http.txt e clique em Ler resposta HTTP salva. Examine X-Lab-Trace. Envie a informação pedida. Arquivo disfarçado pede o formato em minúsculas, enquanto '
        'o exercício de metadados pede a flag completa. Ver comando / código mostra os utilitários equivalentes.'),
    'Logs': (
        'Python 3 · filtro literal e agrupamento de eventos ip=, user=, FAIL e OK.',
        'Use quando a missão entregar registros de acesso.\n\n'
        '1. Selecione o arquivo .log. Você pode carregar o exemplo para aprender o formato.\n'
        '2. No filtro, escreva user=aluno para ler somente essa conta. Vazio mostra todas as linhas disponíveis. '
        'O filtro procura texto literal.\n'
        '3. Clique em Filtrar e agrupar. Leia cada grupo de IP e usuário separadamente. '
        'FAIL é falha de autenticação e OK é acesso aceito.\n'
        '4. Na missão Tentativas em série, procure FAIL → FAIL → FAIL → OK. '
        'Confira os horários nas linhas originais e a regra da história. A ordem mostrada segue o arquivo.\n'
        '5. A resposta desse exercício é o IP dentro de CTF{...}. Ver comando / código oferece '
        'um script Python com o mesmo agrupamento para rodar no terminal.'),
    'Portas': (
        'Leia inventários de portas e confira o estado e o serviço informado.',
        '1. Carregue um exemplo para praticar com uma saída fictícia.\n'
        '2. Compare PORT, STATE e SERVICE. open indica conexão aceita; closed indica conexão recusada; '
        'filtered indica que a resposta foi inconclusiva.\n'
        '3. Se o exercício pedir as portas da própria VM, use Rede → Conferir IPs e consulte ss -lntup '
        'no Guia da aba Rede.\n'
        '4. Para o host informado no enunciado, confira o endereço e as portas antes de usar os campos. '
        'Ver comando mostra os parâmetros atuais.'),
    'Web e sessão': (
        'Respostas HTTP, cabeçalhos, parâmetros e comparação de evidências de sessão.',
        '1. Para uma resposta salva, carregue Cabeçalhos de resposta salva. O painel mostra a leitura de uma resposta de treino.\n'
        '2. Compare status, cabeçalhos e corpo. Para abrir seu próprio arquivo, use Arquivos → Ler resposta HTTP salva. O campo X-Lab-Trace '
        'é a pista da amostra. Em uma resposta 302, Location informa o destino do redirecionamento.\n'
        '3. Para evidências de acesso, use Revisar IDOR/BOLA para comparar duas respostas já obtidas '
        'e conferir o que mudou entre as sessões.\n'
        '4. Se o enunciado fornecer um endereço do laboratório, informe-o em URL do site. '
        'Ver comando mostra os campos atuais.\n'
        'Na aba Links e sitemaps, abra o HTML ou XML salvo para listar as referências publicadas. '
        'Analise os scripts separadamente para conferir rotas construídas em tempo de execução.'),
    'Cliente HTTP': (
        'Consulte uma URL conhecida e leia o status, os cabeçalhos e o corpo.',
        '1. Cole a URL completa, incluindo http:// ou https:// e o caminho que deseja verificar.\n'
        '2. Use GET para ver o corpo ou HEAD para ver apenas os cabeçalhos. Selecione application/json em Accept se o serviço documentar uma resposta JSON.\n'
        '3. Quando o laboratório usar um nome local que não resolve no Kali, preencha IP da VM e mantenha o domínio na URL.\n'
        '4. Clique em Enviar consulta. Em Resultados, procure a linha HTTP e a linha em branco que separa os cabeçalhos do corpo.\n'
        '5. Um 200 indica que o servidor processou a consulta. Em 301 ou 302, confira Location. Em 401 ou 403, confira a regra de acesso. Em 404, confira a URL. Se o curl indicar erro de conexão, confira IP, porta e se a VM está ligada.\n'
        '6. Clique em Salvar saída… para guardar o retorno e compará-lo na aba Revisão IDOR/BOLA.'),
    'Revisão IDOR/BOLA': (
        'Compare duas respostas para revisar se o servidor protege cada objeto individualmente.',
        '1. IDOR/BOLA é uma falha de autorização por objeto. Uma conta recebe dados de um registro que a regra de acesso deveria proteger.\n'
        '2. Separe duas respostas HTTP já coletadas para a mesma operação e o mesmo registro. Uma deve ser da conta autorizada e a outra da conta que deveria receber recusa.\n'
        '3. Clique em Comparar respostas salvas… e coloque cada retorno no campo correspondente. Inclua a linha HTTP, os cabeçalhos e o corpo.\n'
        '4. Clique em Comparar respostas. Se a referência autorizada retornar 200, confira se ela realmente contém o registro.\n'
        '5. Um 401, 403 ou 404 na outra resposta é compatível com recusa. Se retornar 200, compare os campos do corpo. Uma página de login ou mensagem genérica tem significado diferente de dados do registro protegido.\n'
        '6. Registre a regra esperada, a identidade das contas de teste e o campo que sustenta sua conclusão.'),
    'Hashes': (
        'Separe candidatos a hash de um texto e exporte um valor por linha.',
        '1. Cole a evidência ou clique em Abrir texto… para carregar um arquivo UTF-8.\n'
        '2. Deixe Incluir candidatos em hexadecimal ativo para buscar também valores como SHA-256. Desmarque para extrair apenas formatos com prefixo, como bcrypt, Argon2 e crypt do Linux.\n'
        '3. Clique em Extrair hashes. Em Resultados, aparece uma ocorrência de cada candidato, com salt e parâmetros preservados quando fazem parte do valor.\n'
        '4. Confira a origem dos valores. Comprimento e caracteres hexadecimais também podem corresponder a identificadores.\n'
        '5. Clique em Salvar só hashes… para gravar um TXT com um valor por linha.\n'
        '6. Para verificar um texto conhecido, cole-o na seção SHA, selecione o algoritmo e informe o digest esperado. '
        'Calcular e conferir usa os bytes UTF-8 exatos, incluindo espaços e quebras de linha. O resultado mostra o digest e se ele coincide.'),
    'John': (
        'Confira o formato de hashes locais e leia resultados de auditoria já salvos.',
        '1. Abra Hashes para separar os candidatos e salvar o TXT. Preserve o arquivo original para consultar o formato de entrada quando necessário.\n'
        '2. Clique em Abrir John e carregue o exemplo para reconhecer os campos. Um prefixo $6$ indica SHA-512 crypt.\n'
        '3. Selecione o arquivo correspondente ao resultado de auditoria que você já tem. Use Mostrar resultado para consultar os registros disponíveis.\n'
        '4. Se a saída indicar que nenhum hash foi carregado, compare o formato selecionado com o prefixo e os campos do arquivo original. '
        'Se houver hashes reconhecidos sem resultados, confira se o arquivo corresponde à mesma auditoria.'),
    'Hydra': (
        'Entenda os resultados de teste de autenticação e revise o que o servidor registrou.',
        '1. Clique em Abrir Hydra para ver os campos da ferramenta. Serviço, host e porta identificam onde o teste foi registrado.\n'
        '2. Para revisar um teste já feito, reúna a saída e os logs de autenticação do serviço. Em Logs, filtre pelo usuário da auditoria.\n'
        '3. Compare os horários da saída com os eventos de falha, recusa, bloqueio e sucesso no servidor. Um timeout indica falha de comunicação e precisa ser analisado separadamente.\n'
        '4. Se o servidor informa bloqueio ou limitação de frequência, registre o evento junto com o horário e a política esperada.'),
    'Links e sitemaps': (
        'Inventarie referências publicadas nos arquivos do site.',
        '1. Cole a URL completa da página ou do sitemap conhecido e clique em Ler links da URL. Para um domínio local, preencha também o IP da VM se necessário.\n'
        '2. Para trabalhar com arquivos salvos, clique em Abrir HTML ou sitemap XML. Use os botões Exemplo de HTML e Exemplo de sitemap XML para praticar.\n'
        '3. Compare os caminhos no resultado e confira se pertencem ao domínio esperado. '
        'Se o XML listar outros sitemaps, abra as URLs ou os arquivos correspondentes separadamente.\n'
        '4. Confira uma URL conhecida em Web e sessão → Resposta e cabeçalhos.'),
    'Guias': (
        'Consulte o roteiro offline e as dez missões da Operação Elo Frágil.',
        '1. Escolha uma missão ou clique em Ler roteiro PDF… para abrir um enunciado novo.\n'
        '2. Em Resultados, confira as ferramentas sugeridas por desafio, abra a aba indicada e use Guia da aba para ver os passos.\n'
        '3. Confira os candidatos PMERJ{...} contra a evidência original. Para guardar o relatório, clique em Salvar saída…\n'
        '4. O ícone ✦ abre as opções de enunciado, arquivo e API. Quando o texto aponta para uma única aba, '
        'Analisar localmente seleciona essa aba. Use Abrir arquivo… na caixa do enunciado para importar a evidência.\n'
        '5. Para conferir flags literais com o DeepSeek Flash, configure a chave no menu ✦. Chaves sk-or-v1 usam o OpenRouter. '
        'Use Conferir flags no texto com a API para enviar o trecho colado ao provedor configurado.'),
    'Gerador de listas': (
        'Python 3 · combina palavras e sufixos e exporta uma wordlist UTF-8 para Hydra ou John.',
        'Use para criar candidatas a senha em um exercício.\n\n'
        '1. Digite uma palavra por linha na caixa Palavras-base. Exemplo: rede e caderno.\n'
        '2. Em Sufixos, coloque uma entrada por linha, como 42 e 2026. '
        'A lista incluirá rede, rede42, rede2026, caderno, caderno42 e caderno2026.\n'
        '3. A opção de maiúsculas acrescenta variantes como REDE e Rede. '
        'Clique em Gerar prévia para ver a quantidade e as primeiras 40 candidatas.\n'
        '4. Clique em Gerar e salvar .txt. Escolha a pasta e o nome do arquivo. '
        'A exportação contém todas as candidatas únicas, até o limite de 50 mil.\n'
        '5. No John, selecione esse arquivo em Lista de palavras. No Hydra, selecione em Wordlist de senhas. '
        'Ver comando / código gera um script independente com as palavras e sufixos atuais.'),
    'Ferramentas locais': (
        'APT para pacotes Kali; SecLists para coleções de listas; atalhos para John e Hydra.',
        '1. Escolha a ferramenta pela evidência. PCAP usa Capturas, texto codificado usa Codificação, '
        'imagem/binário usa Arquivos e eventos de acesso usam Logs.\n'
        '2. Se um programa estiver ausente, selecione seu pacote e clique em Instalar pacote escolhido. '
        'O Kali poderá pedir autenticação do sistema.\n'
        '3. Após instalar SecLists, procure /usr/share/seclists/Passwords para senhas e '
        '/usr/share/seclists/Discovery/Web-Content para caminhos web.\n'
        '4. John e Hydra abrem em janelas próprias do Cyberpm, também acessíveis pelos atalhos desta aba. '
        'John usa hashes locais; Hydra envia tentativas a um login ativo. Cada janela tem exemplo e comando copiável.\n'
        '5. Para consultar o passo a passo de uma ferramenta, abra Guia completo do CTF e escolha a seção.'),
}

ACTION_TOOLS = {
    'Ler com TShark': 'TShark lê a captura e extrai os campos ou a conversa selecionada.',
    'Abrir no Wireshark': 'Wireshark abre a captura em uma interface gráfica.',
    'Ler resposta HTTP salva': 'Python 3 separa a linha de status, cabeçalhos e corpo de uma resposta HTTP salva.',
    'Montar URL com parâmetro': 'Python 3 codifica o valor na URL. O envio ocorre quando você executa ou abre o navegador.',
    'Converter': 'Python 3 processa Base64, hexadecimal ou XOR dentro do painel.',
    'Assinatura, hash e strings': 'Python 3 lê os bytes e calcula SHA-256 e trechos imprimíveis.',
    'Metadados ExifTool': 'ExifTool consulta os campos de metadados do arquivo.',
    'Filtrar e agrupar': 'Python 3 agrupa as linhas do log por IP e usuário.',
    'Executar Nmap': 'Nmap abre conexões TCP no host e portas informados.',
    'Executar': 'Usa a operação selecionada: curl, SQLmap ou Dalfox.',
    'Gerar prévia': 'Python 3 gera candidatas e mostra as primeiras 40.',
    'Gerar e salvar .txt': 'Python 3 grava a lista completa em um arquivo UTF-8.',
    'Carregar exemplo': 'Preenche os campos com um exemplo de aula e explica o próximo passo.',
    'Limpar exemplo e saída': 'Esvazia os campos e a saída desta ferramenta.',
    'Abrir no navegador': 'Abre a URL no navegador padrão do sistema.',
    'Instalar pacote escolhido': 'APT instala o pacote do Kali escolhido, com autenticação do sistema.',
    'Limpar': 'Limpa os campos do exemplo desta aba.',
    'Sequências, modelos e CSV…': 'Abre o gerador de sequências e dados de teste, com exportação TXT e CSV.',
    'Ler captura': 'Lê a captura local com o filtro de protocolo selecionado.',
    'Wireshark': 'Abre a captura de rede atual no Wireshark.',
    'Conferir IPs': 'Mostra os endereços locais e orienta a conferência do IP da VM.',
    'VMs ligadas no VirtualBox': 'Lista as VMs que estão em execução neste VirtualBox.',
    'Rodar exemplo': 'Carrega e analisa a captura de rede de exemplo.',
    'Selecionar captura…': 'Seleciona o arquivo de captura de rede.',
    'Ler metadados do correio': 'Mostra os protocolos de correio e os metadados TLS visíveis na captura.',
    'Exemplo de correio e TLS': 'Mostra como interpretar metadados de correio e TLS.',
    'Modos AES e exemplos': 'Abre o painel para identificar e testar modos AES.',
    'Exemplo de IV numérico': 'Preenche o exemplo AES com um vetor de inicialização numérico.',
    'Exemplo do desafio Fibonacci': 'Carrega os parâmetros AES do exercício Fibonacci.',
    'Identificar formato do hash': 'Mostra os formatos compatíveis com o valor informado.',
    'Decifrar AES-CBC': 'Usa a chave e o IV informados para decifrar o conteúdo AES-CBC.',
    'Script e comando': 'Mostra o script e os comandos para reproduzir a operação no terminal.',
    'Buscar flag.txt na pasta…': 'Lista flags nos arquivos flag.txt da pasta selecionada.',
    'Resolver XOR crazyx0r': 'Analisa o desafio XOR de exemplo.',
    'Extrair dados da imagem': 'Procura conteúdo embutido na imagem selecionada.',
    'Analisar binário com GDB': 'Mostra a análise local do binário no GDB.',
    'Terminal interativo GDB': 'Abre uma sessão interativa de GDB para o binário selecionado.',
    'Abrir instância': 'Abre a URL da instância do laboratório no navegador.',
    'Revisar IDOR/BOLA': 'Abre a aba para comparar respostas e revisar o controle de acesso.',
    'Links e sitemaps': 'Abre a aba que lista referências publicadas em HTML e sitemaps.',
    'Ler links da URL': 'Consulta a URL preenchida e lista referências publicadas.',
    'Abrir HTML ou sitemap XML…': 'Seleciona um HTML ou sitemap XML salvo para listar referências.',
    'Exemplo de HTML': 'Carrega uma página HTML de treino e lista suas referências.',
    'Exemplo de sitemap XML': 'Carrega um sitemap XML de treino e lista suas entradas.',
    'Enviar consulta': 'Envia a consulta HTTP com o método, a URL e os campos preenchidos.',
    'Exemplo HTTP local': 'Carrega um exemplo de consulta HTTP local.',
    'Revisar duas respostas': 'Abre o painel para inserir e comparar duas respostas HTTP.',
    'Comparar respostas salvas…': 'Seleciona duas respostas HTTP salvas e compara seu conteúdo.',
    'Exemplo de acesso recusado': 'Abre um exemplo de comparação entre acesso permitido e recusado.',
    'Abrir texto…': 'Carrega um arquivo de texto para extrair candidatos a hash.',
    'Extrair hashes': 'Lista os candidatos a hash encontrados no texto.',
    'Salvar só hashes…': 'Grava os candidatos a hash em um arquivo com um valor por linha.',
    'Calcular e conferir': 'Calcula o hash SHA do texto e compara com o valor esperado.',
    'Exemplo de extração e SHA': 'Preenche um exemplo para extrair hashes e conferir um digest SHA.',
    'Abrir guia passo a passo': 'Mostra as instruções da atividade desta aba.',
    'Exemplo de leitura de resultado': 'Mostra como interpretar um resultado de auditoria salvo.',
    'Ler roteiro PDF…': 'Lê o roteiro em PDF e sugere ferramentas por desafio.',
    'Exemplo de enunciado com arquivo': 'Preenche um enunciado de prática que usa uma captura de rede.',
    'Roteiro da prova offline': 'Abre o roteiro de estudo disponível offline no CyberPM.',
    'Arquivo 0640: acesso esperado': 'Carrega um exemplo de arquivo com permissões 0640.',
    'Arquivo 0666: permissão excessiva': 'Carrega um exemplo de arquivo com escrita aberta a todos.',
    'Identidade e grupos do Kali': 'Mostra o usuário e os grupos da sessão local do Kali.',
    'Serviços em escuta no Kali': 'Lista os serviços que estão escutando no Kali.',
    'Conferir permissões': 'Analisa o proprietário, o grupo e as permissões do caminho preenchido.',
    'Salvar ficha…': 'Grava a ficha da revisão de permissões em arquivo.',
    'Conferir instalações': 'Mostra quais programas e listas de apoio estão disponíveis localmente.',
    'Exemplo de conferência': 'Explica como ler o relatório de programas encontrados e ausentes.',
}


class HoverTip:
    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.pending = None
        self.popup = None
        widget.bind('<Enter>', self.schedule, add='+')
        widget.bind('<Leave>', self.hide, add='+')
        widget.bind('<ButtonPress>', self.hide, add='+')
        widget.bind('<Destroy>', self.hide, add='+')

    def schedule(self, event=None):
        self.hide()
        self.pending = self.widget.after(450, self.show)

    def show(self):
        self.pending = None
        if not self.widget.winfo_exists():
            return
        self.popup = tk.Toplevel(self.widget)
        self.popup.overrideredirect(True)
        label = tk.Label(self.popup, text=self.text() if callable(self.text) else self.text, background='#fff3b0', foreground='#18212f',
                         justify='left', wraplength=380, padx=10, pady=7, relief='solid', borderwidth=1)
        label.pack()
        self.popup.update_idletasks()
        x = min(self.widget.winfo_rootx(), self.widget.winfo_screenwidth()-self.popup.winfo_reqwidth()-10)
        y = self.widget.winfo_rooty()+self.widget.winfo_height()+5
        if y+self.popup.winfo_reqheight() > self.widget.winfo_screenheight():
            y = self.widget.winfo_rooty()-self.popup.winfo_reqheight()-5
        self.popup.geometry(f'+{max(0,x)}+{max(0,y)}')

    def hide(self, event=None):
        if self.pending is not None:
            self.widget.after_cancel(self.pending)
            self.pending = None
        if self.popup is not None:
            self.popup.destroy()
            self.popup = None


def with_tip(widget, text):
    HoverTip(widget, text)
    return widget


def show_document(parent, title, description, text):
    dialog = tk.Toplevel(parent)
    dialog.title(title)
    dialog.geometry('900x650')
    dialog.minsize(600, 400)
    frame = ttk.Frame(dialog, padding=12)
    frame.pack(fill='both', expand=True)
    ttk.Label(frame, text=description, wraplength=840, justify='left').pack(anchor='w', pady=(0,8))
    output = ScrolledText(frame, wrap='word', font=('Courier', 10))
    output.pack(fill='both', expand=True)
    output.insert('1.0', text)
    output.configure(state='disabled')
    status = tk.StringVar()

    def copy():
        try:
            write_text(dialog, text)
            status.set('Copiado para a área de transferência.')
        except (OSError, tk.TclError) as exc:
            status.set(f'Falha ao copiar: {exc}')

    bar = ttk.Frame(frame)
    bar.pack(fill='x', pady=(8,0))
    with_tip(ttk.Button(bar, text='Copiar texto', style='CtfRun.TButton', command=copy), 'Copia o texto desta janela para a área de transferência.').pack(side='left')
    with_tip(ttk.Button(bar, text='Fechar', style='CtfInfo.TButton', command=dialog.destroy), 'Fecha esta janela de consulta.').pack(side='left', padx=8)
    ttk.Label(bar, textvariable=status).pack(side='left')
    return dialog


def shell_command(args):
    return shlex.join([str(arg) for arg in args])


def python_script(body):
    return "python3 - <<'PY_CTF'\n" + body.rstrip() + '\nPY_CTF\n'


def conversion_script(text, operation, key, known_prefix='CTF{'):
    from ctf_tools import transform, recover_xor
    body = 'import base64\n\n' + inspect.getsource(recover_xor) + '\n' + inspect.getsource(transform) + '\n'
    body += f'texto = {text!r}\noperacao = {operation!r}\nchave = {key!r}\n'
    body += f'prefixo = {known_prefix!r}\n'
    body += 'print(transform(texto, operacao, chave, prefixo))\n'
    return python_script(body)


def logs_script(path, query):
    body = 'from pathlib import Path\nfrom collections import defaultdict\nimport re\n\n'
    body += inspect.getsource(local_file) + '\n' + inspect.getsource(log_report) + '\n'
    body += f'print(log_report({path!r}, {query!r}))\n'
    return python_script(body)


def wordlist_script(seeds, suffixes, variations):
    body = 'from pathlib import Path\nimport os\nimport tempfile\n\n'
    body += inspect.getsource(generate_wordlist) + '\n' + inspect.getsource(save_wordlist) + '\n'
    body += f'palavras = {seeds!r}\nsufixos = {suffixes!r}\n'
    body += f'lista = generate_wordlist(palavras, sufixos, {variations!r})\n'
    body += "save_wordlist('lista-ctf.txt', lista)\nprint(len(lista), 'candidatas salvas em lista-ctf.txt')\n"
    return python_script(body)


def john_terminal(hashes, words, format_name):
    args = ['john', '--pot=ctf-terminal.pot']
    if format_name.strip():
        args += ['--format='+format_name.strip()]
    run = args + ['--wordlist='+(words or 'PALAVRAS.txt'), hashes or 'HASHES.txt']
    show = args + ['--show', hashes or 'HASHES.txt']
    return shell_command(run) + '\n' + shell_command(show)


def hydra_terminal(target, service, user, words, port, tasks, delay, module, stop_first):
    args = ['hydra', '-l', user or 'USUARIO', '-P', words or 'SENHAS.txt', '-t', tasks or '1',
            '-W', delay or '1', '-v']
    if stop_first:
        args += ['-f']
    if port:
        args += ['-s', port]
    args += [target or '127.0.0.1', service]
    if module:
        args += [module]
    return shell_command(args)
