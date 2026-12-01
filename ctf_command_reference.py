"""Commands for inspecting the local machine and supplied CTF evidence."""

COMMAND_REFERENCE = {
    'Rede': """Rede da VM · diagnóstico local

1. Confira as interfaces e os endereços.
ip -br link
ip -br addr
Observe se a interface esperada está UP e recebeu o endereço previsto. Se o desafio roda em outra VM, execute ip -br addr no console dela para confirmar o IP. No CyberPM, Rede → Conferir IPs mostra a interface, rotas e vizinhos da VM atual e, com um PCAP aberto, os endereços observados na captura.
tshark -n -r captura.pcapng -q -z endpoints,ip -z endpoints,ipv6
No Wireshark, consulte Estatísticas → Endpoints e veja as abas IPv4 e IPv6. Use o papel dos IPs no tráfego e o enunciado para identificar o alvo.

2. Confira as rotas e a tabela de vizinhos.
ip route
ip route get IP_DO_LAB
ip neigh
A rota indica a interface e o gateway escolhidos pela VM. Em ip neigh, compare IP, MAC e interface. REACHABLE é uma entrada confirmada recentemente; STALE indica que a confirmação é antiga. Uma tabela vazia pode significar ausência de comunicação prévia.

3. Veja as portas em escuta na sua VM.
ss -lntup
Confira endereço local, porta e protocolo. 127.0.0.1 indica escuta apenas local. A coluna de processo pode depender das permissões do usuário.

4. Confira a configuração de nomes da VM.
cat /etc/resolv.conf
Use para conferir os resolvedores configurados. Para descobrir o que ocorreu no desafio, analise as consultas e respostas do PCAP na seção Capturas.
""",
    'Capturas': """TShark e Wireshark · evidências salvas

1. Identifique o tipo e a janela de tempo.
capinfos captura.pcapng
tshark -n -r captura.pcapng -c 100 -T fields -e frame.number -e frame.time_relative -e frame.protocols
-r abre a captura local, -n evita resolução de nomes e -c limita os quadros lidos. Retire -c para ler toda a captura.

2. DNS · compare consultas, respostas e registros TXT.
tshark -n -r captura.pcapng -Y 'dns.flags.response == 0' -T fields -e frame.number -e dns.qry.name
tshark -n -r captura.pcapng -Y 'dns.flags.response == 1' -T fields -e frame.number -e dns.qry.name -e dns.a -e dns.txt
Se o desafio mencionar um domínio, procure-o em dns.qry.name. Para uma pista em TXT, confira o quadro da resposta e o conteúdo em dns.txt.

3. ARP e DHCP · compare IP, MAC e atribuição de endereço.
tshark -n -r captura.pcapng -Y arp -T fields -e frame.number -e arp.opcode -e arp.src.proto_ipv4 -e arp.src.hw_mac -e arp.dst.proto_ipv4
tshark -n -r captura.pcapng -Y dhcp
Em ARP, compare os endereços MAC anunciados para o mesmo IP. Em DHCP, leia a sequência Discover, Offer, Request e Ack no Wireshark e anote o servidor e o endereço atribuído.

4. HTTP · encontre método, recurso e status.
tshark -n -r captura.pcapng -Y http -T fields -e frame.number -e tcp.stream -e http.request.method -e http.host -e http.request.uri -e http.response.code
Compare o pedido e a resposta pelo tcp.stream. O filtro http depende de o protocolo estar visível e reconhecido na captura.

FTP e Telnet · liste os quadros e anote tcp.stream.
tshark -n -r captura.pcapng -Y 'ftp || ftp-data || telnet' -T fields -e frame.number -e tcp.stream -e _ws.col.Protocol
tshark -n -r captura.pcapng -q -z endpoints,ip -z endpoints,ipv6 -z conv,tcp -z conv,udp
O segundo comando agrupa endereços e pares de IP e porta. Use o número do
fluxo da primeira saída para reconstituir a conversa com o comando abaixo.

5. TCP · leia a conversa indicada pelo enunciado.
tshark -n -r captura.pcapng -Y tcp -T fields -e frame.number -e tcp.stream -e frame.protocols
tshark -n -r captura.pcapng -q -z follow,tcp,ascii,0
Troque 0 pelo índice obtido na primeira linha de análise. No Wireshark, selecione um pacote da conversa e use Seguir → Fluxo TCP.

6. Correio e TLS · identifique o protocolo e o quadro de interesse.
tshark -n -r captura.pcapng -Y 'smtp || pop || imap || tls'
Em texto claro, use Seguir → Fluxo TCP para ler a conversa. Com TLS, registre os metadados visíveis, como horário, endpoints e protocolo. O conteúdo depende do material de decifração fornecido pelo exercício.

7. Repita no Wireshark
Abra o arquivo em Arquivo → Abrir. Digite um filtro na barra superior e pressione Enter.
• DNS: use dns ou dns.txt. Selecione a resposta e expanda Domain Name System → Answers.
• ARP: use arp. Expanda Address Resolution Protocol e confira os campos de IP e MAC do remetente.
• DHCP: use dhcp. Expanda Dynamic Host Configuration Protocol e confira Message Type, Server Identifier e o endereço oferecido.
• HTTP: use http. Compare o GET e a resposta. Clique com o botão direito em um dos dois e use Seguir → Fluxo TCP para ler o corpo.
• TCP: filtre tcp.stream == 0. Substitua 0 pelo índice do fluxo. Use as colunas de origem e destino para identificar quem iniciou.
• Correio e TLS: use smtp || pop || imap || tls. Confira se a conversa está em texto claro antes de procurar a resposta no fluxo.
• Rastreie uma flag pelo número mostrado no painel. Por exemplo, frame.number == 7 abre o quadro do exercício HTTP.
wireshark -r captura.pcapng -Y 'frame.number == 7'

Exemplo guiado da aba Rede · Requisição e resposta HTTP
O quadro 6 contém GET /relatorio. O quadro 7 responde 200 OK e contém CTF{http_em_claro} no corpo. Para reproduzir no terminal:
tshark -n -r captura.pcapng -Y http -T fields -e frame.number -e tcp.stream -e http.request.uri -e http.response.code
tshark -n -r captura.pcapng -q -z follow,tcp,ascii,0

Use o caminho do PCAP carregado pelo exemplo. No Wireshark, filtre http e siga o fluxo TCP da resposta. Em Rede, o relatório destaca a flag e indica quadro e campo quando reconhece um formato de flag nos dados lidos. Anote a origem antes de copiar o valor.
""",
    'Arquivos': """Identificar, comparar e ler arquivos locais

file -- evidencia.bin
sha256sum -- evidencia.bin
xxd -l 32 evidencia.bin
strings -a -n 6 -- evidencia.bin | head -n 50
exiftool -G1 -a -s -- evidencia.bin

Comece pelo formato e pelo hash. Confira a assinatura nos primeiros bytes, depois procure pistas no texto imprimível e nos metadados. Uma extensão pode estar incorreta. Se o arquivo for ELF, examine o cabeçalho com readelf.

readelf -h -- programa
pdftotext 'enunciado.pdf' -
unzip -l desafio.zip
unzip -p desafio.zip README.md

Em ZIP, use o caminho exato do enunciado que apareceu na listagem. Em PDF, procure o objetivo e o nome dos anexos. Em ELF, registre arquitetura, tipo e o trecho relevante da saída de strings.
""",
    'Logs': """Filtrar registros e montar uma linha do tempo

head -n 30 acesso.log
grep -inF -- 'TERMO_DO_ENUNCIADO' acesso.log
grep -inE -- 'alert|denied|error' eventos.log
grep -n -C 2 -F -- 'ID_DO_EVENTO' eventos.log

Primeiro descubra as colunas e o fuso horário. Use -F para termos literais, -E para alternativas e -C 2 para mostrar contexto. Compare origem, identificador e horário. Preserve o número da linha ao registrar a evidência.

grep -nE -- '(CTF|CASCO|PME?RJ|HTB)[{][^}]+[}]' resultado.txt

Na prova, comece procurando os prefixos PMRJ{ e PMERJ{ nos arquivos que recebeu. Restrinja a busca à pasta das evidências.
grep -rInF -e 'PMRJ{' -e 'PMERJ{' -- PASTA_DAS_EVIDENCIAS
grep -rInoE -- 'PME?RJ[{][^{}[:space:]]+[}]' PASTA_DAS_EVIDENCIAS

A primeira busca mostra arquivo e linha. A segunda extrai a flag inteira. Confira o trecho de origem e preserve as chaves. Quando a evidência for binária, use a seção Arquivos ou Capturas para extraí-la antes.
""",
    'Web e sessão': """Inspecionar uma resposta HTTP fornecida

sed -n '1,/^[[:space:]]*$/p' resposta.http
grep -inE -- '^(location|content-type|set-cookie|x-lab-flag):' resposta.http
grep -inE -- 'flag|CTF[{]|PME?RJ[{]' resposta.http
python3 -c 'from ctf_tools import html_route_report; import sys; print(html_route_report(sys.argv[1]))' pagina.html
diff -u resposta-autorizada.http resposta-restrita.http
less relatorio-sqlmap.txt

Comece pela linha de status. Confira os cabeçalhos para entender redirecionamento, tipo de conteúdo e sessão. Examine o corpo e localize a pista pedida. A aba Arquivos → Ler resposta HTTP salva também mostra essa separação.
""",
    'Escalada de privilégios': """Conferir permissões na VM da aula

id
ss -lntup
stat -- ARQUIVO_DO_ENUNCIADO
namei -l -- /caminho/do/arquivo
ls -ld -- /caminho/do/diretorio
less relatorio-metasploit.txt

Leia UID e grupos em id. Em stat, compare proprietário, grupo e modo com as permissões esperadas. namei -l mostra permissões de cada componente do caminho, inclusive os diretórios pais. Registre qual permissão explica o acesso observado na ficha da aula.
""",
    'Codificação': """Verificar conversões e hashes

printf '%s' 'YWJj' | base64 -d
printf '%s' '616263' | xxd -r -p
printf '%s' 'abc' | sha256sum
openssl dgst -sha256 evidencia.bin

Os dois primeiros comandos convertem representações em bytes. Os outros
calculam um resumo SHA-256 do texto ou do arquivo. Para usar os mesmos
processamentos da aba em um script, clique em Ver comando.
""",
    'Portas': """Consultar um inventário local

ss -lntup
less inventario-nmap.txt
grep -nE '(^PORT|^[0-9]+/(tcp|udp))' inventario-nmap.txt

ss lista sockets locais. O filtro lê o cabeçalho e as linhas de portas de
uma saída Nmap já salva. Em SERVICE, confira se o relatório contém uma
identificação observada ou apenas o nome normalmente associado à porta.
""",
    'Gerador de listas': """Gerar dados de teste

seq -w 0 99 > numeros.txt
python3 -c 'from study_lists import patterned_rows; print(*patterned_rows("amostra-{a}{d}", "AB"), sep=chr(10))' > amostras.txt
wc -l numeros.txt amostras.txt
head -n 5 amostras.txt

Execute o comando Python na pasta do CyberPM. O modelo acima gera 20
linhas com A ou B e um dígito. {d} representa um dígito, {l} uma letra
minúscula, {u} uma maiúscula e {a} um caractere do conjunto escolhido.
O gerador aceita até 50 mil linhas por operação. A sequência pode ser
exportada em TXT ou CSV pela janela Sequências, modelos e CSV.
""",
    'Ferramentas locais': """Conferir executáveis e arquivos antes da prova

command -v tshark wireshark nmap sqlmap msfconsole john crunch hydra
ls -lh /usr/share/wordlists/rockyou.txt /usr/share/wordlists/rockyou.txt.gz
gzip -l /usr/share/wordlists/rockyou.txt.gz

O primeiro comando mostra os utilitários presentes no PATH. O segundo
confere as variantes do RockYou. Se a lista estiver compactada, gzip -l
mostra informações sobre o arquivo compactado.
""",
    'Guia offline da aula': """Conferência antes de desligar a rede

command -v python3 tshark wireshark file strings exiftool xxd unzip john
python3 --version

Confira quais comandos existem na VM. Abra um PCAP, um log e um exemplo de codificação antes da prova. Copie o material e os guias que a prova permitir para a pasta de trabalho local. Guarde a saída com o nome do desafio para poder localizar a origem da flag depois.
""",
}
