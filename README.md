<p align="center">
  <img src="docs/images/banner.svg" alt="Cyberpm" width="100%">
</p>

# Cyberpm

**Ferramenta de apoio à auditoria de segurança de aplicações web para Kali Linux**, com interface gráfica, execução pelo terminal, reconhecimento de domínios, inventário técnico, acompanhamento das fases, relatórios HTML e integração opcional com Telegram.

**Repositório oficial:** https://github.com/Luistn/Cyberpm
**Versão:** [1](docs/releases/v1.7.59.md) — achados organizados e evidências vinculadas ao alvo. Release técnica: `v1.7.59`. Consulte também [VERSION](VERSION).

> **Uso autorizado:** execute verificações ativas somente em sistemas próprios ou com autorização expressa. URLs de terceiros identificadas durante a coleta, como CDNs e redes sociais, não passam automaticamente a integrar o escopo autorizado. Um alerta automatizado não comprova, por si só, uma vulnerabilidade.

## Interface do sistema

Capturas reais da **v1.7.54 no Windows**, em sessão de demonstração sem credenciais ou varreduras. A instalação e os comandos desta documentação continuam direcionados ao Kali Linux.

![Painel atual do Cyberpm v1.7.54 no Windows](docs/images/painel-atual-windows.jpg)

<details>
<summary>Ver menu lateral, abertura e painel CTF</summary>

![Menu lateral da v1.7.54 no Windows](docs/images/menu-atual-windows.jpg)

![Abertura da v1.7.54 no Windows](docs/images/abertura-atual-windows.jpg)

![Painel CTF da v1.7.54 no Windows](docs/images/ctf-atual-windows.jpg)

</details>

[Origem das capturas e galeria do Kali](docs/CAPTURAS.md) · [Referência de comandos](docs/COMANDOS.md) · [Instalação](#instalação-no-kali-linux--passo-a-passo) · [Telegram](docs/TELEGRAM.md)

## Para que serve?

O **Cyberpm** reúne em uma interface única recursos de apoio à análise de aplicações web:

- **Reconhecimento de domínio:** consultas públicas WHOIS, RDAP e DNS, incluindo registros e informações cadastrais divulgadas pelos serviços de registro.
- **Inventário técnico:** identificação de serviços, tecnologias, páginas, arquivos JavaScript, endpoints e APIs.
- **Verificações de segurança:** organização de até 29 fases, de acordo com as ferramentas instaladas e a aplicabilidade ao alvo.
- **Acompanhamento:** visualização de progresso, logs e achados durante a execução.
- **Relatórios:** geração de HTML ao concluir ou interromper uma análise, com os resultados disponíveis até aquele momento.
- **Telegram:** notificações e tentativa de envio do relatório para um chat configurado.
- **Terminal ou Cyberpm:** execução por comandos `cyberpm` ou pela interface gráfica.

## Fluxo de Bug Bounty

**Terminal** abre o log ao vivo em uma janela separada. O relatório HTML inclui uma tabela de cobertura com links para as evidências de cada fase.

O botão lateral **Guia de ferramentas** abre uma trilha de cinco níveis. Selecione um objetivo para ver as ferramentas associadas e orientações de revisão. Em **Ferramentas por fase**, consulte o inventário das 29 fases e os comandos de referência. **Inventariar lista local** lê um arquivo com um host ou URL por linha e conta hosts únicos, URLs sem query string e nomes de parâmetros. No terminal, use `cyberpm bug-bounty` ou `cyberpm bug-bounty --nivel 2`.

**Bug Bounty** abre o diálogo para executar o conjunto reduzido de fases. Use **Ferramentas instaladas** ou `cyberpm bug-bounty --ferramentas` para consultar as ferramentas de inventário disponíveis. **Iniciar teste** mantém o fluxo geral e suas seleções atuais. Antes de iniciar, confirme que alvo e verificações estão autorizados. A janela também permite marcar **WordPress**, que inclui o inventário passivo do WPScan.

O log de início mostra a origem do alvo, as fases selecionadas na interface e a disponibilidade local das ferramentas dos cinco níveis. O catálogo e a janela do guia ficam em `tool_guide/`. Os relatórios de verificação incluídos no projeto ficam em `docs/verification/`, e `verify.py` grava novas saídas em `reports/` por padrão.

O fluxo dedicado cobre reconhecimento, portas e tecnologias, conteúdo/crawl, JavaScript, APIs e parâmetros, verificações de vulnerabilidade e inventários de achados. Os resultados do Nuclei e dos demais scanners são candidatos e precisam de validação manual. Subdomínios descobertos não entram automaticamente no escopo: use **Subdomínios**, escolha um host e confirme a autorização antes de analisá-lo.

Use **Achados** e **Relatório** para revisar evidências e recomendações. Testes de lógica de negócio, IDOR entre duas contas, race conditions e fluxos autenticados exigem revisão manual com contas de teste autorizadas. O fluxo não aplica automaticamente payloads de exploração nem envia relatórios ao programa. Respeite exclusões, limites de requisições e requisitos de identificação publicados pelo programa.

**Novidades da 1.7.x:** Shodan com consulta de IP e pesquisa por pais, estado e cidade; botao Brute force com validacao de uma senha; selecao de wordlist e aplicacao de opcoes mantem as janelas abertas. Pesquisa Shodan requer chave API e acesso compativel com a conta.

**Limitações:** nem todas as fases se aplicam a todos os sites. Algumas dependem de ferramentas externas não instaladas pelos requisitos básicos. Informações de titulares e contatos podem estar ocultas por privacidade. Resultados precisam ser revisados manualmente.

## Instalação no Kali Linux — passo a passo

### 1. Instale os requisitos básicos

Abra o terminal do Kali e execute os comandos **separadamente**:

```bash
sudo apt update
sudo apt install -y git python3 python3-tk bash curl whois dnsutils
```

### 2. Baixe o projeto oficial

```bash
git clone https://github.com/Luistn/Cyberpm.git
```

### 3. Entre na pasta criada

```bash
cd Cyberpm
```

### 4. Instale o comando `cyberpm`

```bash
bash instalar.sh
```

O instalador cria um atalho para o executável em `~/.local/bin/cyberpm`. **Mantenha a pasta clonada**, pois o atalho aponta para os arquivos nela.

### 5. Abra um novo terminal e teste

```bash
cyberpm --h
cyberpm --versao
cyberpm open
```

Se aparecer `cyberpm: command not found`, adicione `~/.local/bin` ao `PATH`. No Kali, que geralmente usa Zsh:

```bash
export PATH="$HOME/.local/bin:$PATH"
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

Se estiver usando Bash, substitua `~/.zshrc` por `~/.bashrc`.

### 6. Faça a primeira utilização

Na interface, informe **um alvo autorizado**, escolha o modo e as fases desejadas e inicie a análise. Acompanhe as áreas de **Log**, **Fases**, **Achados** e **Relatório**. Consulte o log se alguma ferramenta externa estiver ausente.

**Alternativa sem Git:** na [página do projeto](https://github.com/Luistn/Cyberpm), clique em **Code → Download ZIP**, extraia o conteúdo, abra o terminal na pasta extraída e execute `bash instalar.sh`.

## Painel CTF

Abra o menu ☰ e clique em **CTF** para abrir a bancada. **Mostrar atalhos** exibe as opções de importação e inspeção. **Mostrar painel de ferramentas** exibe as abas de análise. **Nova tarefa…** abre outra janela com controles e resultados próprios. Use **Estudos do CTF** para acessar os exercícios.

![Painel CTF atual com atalhos e ferramentas abertos, no Windows](docs/images/ctf-atual-windows.jpg)

- **Capturas** abre PCAP/PCAPNG com TShark, extrai consultas DNS, aplica filtro de exibição e reconstrói uma conversa TCP pelo índice. Há um botão para abrir o arquivo no Wireshark.
- **Codificação** converte Base64 e hexadecimal em texto e aplica XOR com chave hexadecimal de um byte. Essas operações funcionam sem programas externos.
- **Arquivos** identifica assinaturas comuns, calcula SHA-256 e mostra texto imprimível. ExifTool oferece a leitura de metadados.
- **Logs** filtra texto literal e agrupa eventos `FAIL/OK` com campos `ip=` e `user=`. A sequência segue a ordem do arquivo. Compare horários e regras da missão manualmente.
- **Portas** executa Nmap com portas ou intervalos escolhidos, incluindo `8780-8789`.
- **Web e sessão** consulta respostas com curl e cookie opcional ou executa SQLmap/Dalfox diretamente em uma URL com parâmetros, sem depender da descoberta feita pelas fases.
- **Gerador de listas** cria candidatas a partir de palavras e sufixos, mostra prévia e exporta em TXT.
- **Ferramentas locais** explica as ferramentas e permite instalar os pacotes escolhidos no Kali usando a autenticação do sistema. O SecLists é instalado em `/usr/share/seclists`.

### Importar CTF externo

No painel CTF, **Arquivo ou ZIP…**, **Pasta…** e o arrastar e soltar
iniciam a leitura automática das evidências locais. A importação mostra a
ferramenta indicada e os comandos em ordem. A leitura roda sem IA, mostra as
candidatas a flag e registra a origem em **Passos da análise**. Use **Rede**
para aplicar filtros de ARP, DHCP, DNS, HTTP, TCP e correio a capturas locais.
Para desafios fornecidos apenas por URL ou VM, importe uma evidência salva,
como captura PCAP, log ou resposta HTTP.

**Inspecionar VM…** lê pastas e imagens de disco em modo somente leitura. A janela mostra o caminho em análise, o andamento e os resultados conforme aparecem. O relatório distingue candidatas a flag de possíveis hashes e roteiros encontrados nos arquivos.

Use **Opções de importação…** para selecionar uma evidência individual, um ZIP ou uma pasta. Arquivos podem ser encaminhados a Capturas, Arquivos, Logs, John (hashes ou wordlist) e Hydra (wordlist). Uma URL pode ser preparada em Web e sessão para você escolher a operação.

ZIPs e pastas são copiados para ~/.config/cyberpm/ctf-imports. O importador mostra README.md, README.txt ou enunciado.md/txt e lista os arquivos disponíveis. **Preparação da VM** oferece os comandos do laboratório para leitura e cópia. Inicie o laboratório no terminal seguindo essas instruções; para máquinas virtuais, siga a preparação no VirtualBox indicada pelo autor.

O limite inicial de extração é 512 MiB e pode ser ajustado na janela. A importação admite até 10.000 entradas. Caminhos que escapam da pasta de destino, links e entradas duplicadas são rejeitados. **Criar pacote modelo** salva um ZIP pequeno para testar a importação.

Opcionalmente, o pacote pode incluir um arquivo ctf.json na raiz com este formato:

~~~json
{
  "title": "Meu laboratório",
  "description": "Enunciado do desafio",
  "instructions": "Leia README.md e selecione os arquivos nas ferramentas.",
  "url": "http://127.0.0.1:8765/",
  "setup": ["python3 -m http.server 8765 --bind 127.0.0.1"]
}
~~~

Se houver uma única pasta na raiz do ZIP, o manifesto e o README também podem ficar dentro dela. Arquivos de Docker Compose são reconhecidos para sugerir o comando de preparação.

Em **Arquivos**, Ler resposta HTTP salva separa a linha de status, os cabeçalhos e o corpo de um arquivo de texto. Em **Codificação**, Descobrir chave XOR recupera a chave de um byte a partir de um prefixo conhecido. Em **Web e sessão**, Parâmetro e Valor permitem montar a URL de um teste manual de SQL/XSS antes de executar a requisição ou abrir no navegador.

As abas têm botões superiores coloridos. Passe o mouse para consultar o programa usado. A descrição da aba aparece abaixo dos botões. **Guia da aba** abre as instruções da ferramenta no guia completo.

Em **Estudo → Escalada de privilégios**, selecione a imagem da VM da aula e use **Salvar ficha** para exportar o caminho da imagem e as anotações das tarefas em TXT. Abra a VM no hipervisor do computador hospedeiro.

**Ver comando / código** oferece uma versão copiável com os campos atuais para o terminal do Kali. Capturas, portas e web mostram comandos das ferramentas. Codificação, logs e geração de listas mostram scripts Python independentes, usando a biblioteca padrão. Campos de arquivo vazios usam modelos em MAIÚSCULAS que devem ser substituídos. As janelas John e Hydra também oferecem esses controles. Cookies preenchidos aparecem no comando web quando você abre essa opção.

Nas abas de prática, selecione um exemplo pelo nome da tarefa. A escolha preenche
os campos e mostra o próximo passo. Em **Rede**, a escolha também lê a captura
e mostra a resposta esperada. Os exemplos de **Portas** e **Web e sessão** usam
inventários fictícios ou respostas HTTP salvas. Em **Arquivos**, abra
**Ferramentas especiais de arquivo** para ver as opções de análise específicas.

**Gerador de listas:** digite palavras-base e sufixos, uma entrada por linha, escolha variantes de maiúsculas e use Gerar prévia. Gerar e salvar .txt exporta todas as candidatas únicas (até 50 mil). Isso cria uma wordlist própria para selecionar no Hydra ou John. O pacote SecLists continua disponível separadamente na aba Ferramentas locais.

**John e Hydra** abrem em suas próprias janelas pelo menu principal ou pelos atalhos em Ferramentas locais. Cada janela tem Carregar exemplo e Limpar exemplo. No John, o exemplo preenche **Colar hash** com um hash SHA-512 crypt e seleciona uma lista de quatro palavras. Clique em **Iniciar** para ver o formato detectado e a senha do exemplo, `caderno42`. No Hydra, o exemplo inicia o formulário local e prepara usuário, porta, campos e quatro senhas; ao iniciar, espere rede2026. Limpar exemplo no Hydra também encerra seu serviço de treino. Os exemplos web são intencionalmente vulneráveis para uso local em aula.

As ferramentas externas precisam estar instaladas no ambiente que executa o Cyberpm. O botão **Parar processo** interrompe a execução externa. **Salvar saída** exporta o texto visível. Resultados e respostas podem conter dados da sessão ou do laboratório.

Nos exercícios locais, inicie primeiro o servidor do ZIP no mesmo Kali. O endereço `127.0.0.1` se refere ao ambiente que está executando a ferramenta. Cookies, respostas de scanners e estados de portas precisam ser interpretados conforme a história do desafio. As missões OWASP incluem análise manual das regras de acesso e de negócio.

## Comandos disponíveis

Consulte a [referência organizada por tarefa](docs/COMANDOS.md), com opções conferidas na ajuda da v1.7.54.

### John the Ripper na interface

Na fileira superior, clique em **John**. Selecione o executável e uma lista de palavras
descompactada. Use **Colar hash** ou selecione um arquivo local de hashes próprios ou autorizados.
O campo **Colar hash** tem prioridade quando preenchido. O formato é opcional:
vazio usa a detecção do John. O terminal informa o formato carregado e avisa quando o
John reconhece mais de um formato. Se o John não carregar o hash, confira se ele está
completo e informe o formato de origem quando souber qual é.
Para hashes colados em formatos de tamanho conhecido, o painel informa a posição
do primeiro caractere inválido ou excedente e indica quando faltam caracteres.
Em hashes hexadecimais sem formato informado, um possível excedente aparece como
uma sugestão se o John rejeitar a entrada.
Se o John estiver ausente no Kali, confirme a instalação e o Cyberpm abrirá a autenticação do sistema para instalar o pacote `john`.

Use **Iniciar** e acompanhe o log. Ao concluir, o painel destaca as senhas recuperadas.
Use **Parar** para interromper ou **Mostrar recuperadas** para consultar novamente a última
execução nessa janela. Cada execução tem seu próprio
arquivo pot e sessão em `~/.config/cyberpm/john-results/`, separado dos relatórios web
e do pot padrão do John. O hash colado é salvo na pasta da execução para a consulta posterior.
Esses arquivos podem conter senhas recuperadas em texto claro.
Fechar a janela ou o aplicativo interrompe o processo. O painel não depende de alvo web
nem de proxychains. Não inicia automaticamente com as 29 fases.

### Sherlock na interface

Na fileira superior, clique em **Sherlock**, informe um nome de usuário e inicie a busca
por perfis públicos. Se o Sherlock estiver ausente no Kali, confirme a instalação e o
Cyberpm abrirá a autenticação do sistema para instalar o pacote `sherlock`. O projeto
oficial também recomenda `pipx install sherlock-project`. Os resultados
ficam em `~/.config/cyberpm/sherlock-results/`. Correspondências são indícios e podem
ser falsos positivos. Use a busca apenas para fins legítimos e respeitando as regras dos
serviços consultados.

**Scan PHP** também está na fileira superior e continua usando o alvo preenchido no painel.
Os botões de ajuda `?` usam tamanho compacto; as demais ferramentas ficam organizadas na
seção **AÇÕES**.

```bash
cyberpm                                  # atualiza automaticamente e abre a interface
cyberpm open                             # abre a interface gráfica
cyberpm --h                              # exibe a ajuda
cyberpm --versao                         # exibe a versão instalada
cyberpm --alvo "https://exemplo.com" --rapido
cyberpm --alvo "https://exemplo.com" --completo
cyberpm --alvo "https://exemplo.com" --profundo
cyberpm --alvo "https://exemplo.com" --fases 1,2,3,6
cyberpm --alvo "https://exemplo.com" --completo --obs "Auditoria autorizada"
cyberpm --atualizar                      # consulta e tenta instalar a release oficial
cyberpm --sem-verificar-atualizacao       # abre sem consultar atualizações
cyberpm bug-bounty --nivel 2              # consulta o guia, sem iniciar varredura
cyberpm bug-bounty --ferramentas          # mostra disponibilidade local
cyberpm ctf --help                       # ajuda da bancada no terminal
cyberpm --vm --help                      # opções de inspeção de evidências locais
cyberpm exportar-sarif --help            # exportação de achados já salvos
cyberpm revisar-exposicao --help         # revisão de capturas HTTP locais
cyberpm --reparar-navegador              # instala/repara Playwright e Chromium
```

Para ambientes de teste com **HTTP Basic**, há suporte a `--usuario conta_teste --pedir-senha`. A senha é solicitada sem ser mostrada no terminal. Isso **não equivale a login automático em formulários web**. Não coloque senhas em `--obs` ou em comandos compartilhados.

## Telegram — configurar notificações e relatórios

A integração é opcional. O tutorial completo está em **[docs/TELEGRAM.md](docs/TELEGRAM.md)**.

1. No Telegram, abra o bot oficial [@BotFather](https://t.me/BotFather) e envie `/newbot`.
2. Escolha o nome e o nome de usuário do bot (terminado em `bot`). Guarde o **token** fornecido; ele é secreto.
3. Abra a conversa com seu novo bot e envie `/start`.
4. Para localizar o **Chat ID**, consulte `https://api.telegram.org/botSEU_TOKEN/getUpdates` em seu navegador, substituindo `SEU_TOKEN` apenas localmente. Procure `message.chat.id`. Se `result` estiver vazio, envie uma mensagem ao bot e consulte novamente.
5. Abra `cyberpm open` e selecione **Telegram** pelo menu ☰. Informe **Token** e **Chat ID**, habilite **Enviar notificações**, salve e use **Testar**. O botão **Mostrar dados** alterna a visibilidade dos dois campos.
6. Ao concluir ou interromper uma análise web, o sistema tenta enviar o relatório HTML ao chat configurado. Com as notificações habilitadas, a inspeção de VM no CTF também tenta enviar ao chat as candidatas a flag encontradas durante a leitura.

![Seção Telegram na interface](docs/images/telegram-real.png)

> **Privacidade:** não publique token, Chat ID privado, capturas com credenciais, logs ou relatórios contendo dados sensíveis. A configuração local do Telegram não deve ser enviada ao GitHub.

## Atualizações

As versões oficiais são publicadas em: **https://github.com/Luistn/Cyberpm/releases**.

Ao executar `cyberpm`, o programa consulta o GitHub e tenta instalar automaticamente as atualizações oficiais antes de abrir a interface. Use `cyberpm --sem-verificar-atualizacao` para abrir sem consultar o GitHub, ou `cyberpm --atualizar` para atualizar manualmente. A instalação requer um clone Git na branch `main`, com o remoto oficial. O atualizador preserva as configurações em `~/.config/cyberpm`. Sem saída personalizada, as novas execuções usam `~/.local/share/cyberpm/out` (ou `$XDG_DATA_HOME/cyberpm/out`); instalações antigas podem manter resultados em `cyberpm-out`.

Para que a verificação funcione, o arquivo `update_config.json` do projeto deve conter:

```json
{
  "github_repo": "Luistn/Cyberpm",
  "auto_update": true
}
```

**Verificar se existe atualização:**

```bash
cyberpm --atualizar
```

**Atualização automática para Cyberpm 1.2:** a release técnica `v1.6.6` é compatível com o atualizador antigo da `v1.6.4`. Basta executar `cyberpm`: a instalação consulta o GitHub, instala por fast-forward e reinicia. A interface mostra **1.2** e `cyberpm --versao` mostra **Cyberpm 1.2 (release 1.6.6)**. Não é necessário `git pull` manual nesta transição. A instalação deve ter sido clonada do repositório oficial, estar em `main`, sem alterações locais no código e com acesso ao GitHub. O procedimento manual abaixo permanece como alternativa para instalações sem esses requisitos.

**Atualizar uma instalação clonada com Git:**

```bash
cd ~/Cyberpm
git pull --ff-only
bash instalar.sh
```

Se você clonou o projeto em outra pasta, entre nela antes de executar `git pull`. Para quem instalou pelo ZIP, baixe a versão mais recente em [Releases](https://github.com/Luistn/Cyberpm/releases) e siga as instruções da publicação.

### Nmap, Nuclei e métodos de API

Nmap recebe o host do alvo, sem caminho de página. Nuclei recebe a raiz da mesma origem, a página selecionada e as URLs descobertas nesse host. Informar `https://app.exemplo.test/login.php` não amplia automaticamente o escopo para outros subdomínios ou para o domínio pai.

Nmap tem limite total padrão de 900 segundos (15 minutos) e Nuclei de 900 segundos (15 minutos), preservando resultados parciais para que a execução avance até CVEs e o relatório. O botão **Pular** continua disponível. O Nuclei usa por padrão 10 requisições por segundo, 5 tarefas simultâneas, timeout de 10 segundos por requisição e 1 nova tentativa. Para ajustar esses limites, abra o programa com:

```bash
NMAP_TIMEOUT=900 NUCLEI_TIMEOUT=1800 NUCLEI_RATE_LIMIT=10 NUCLEI_CONCURRENCY=5 NUCLEI_REQUEST_TIMEOUT=10 NUCLEI_RETRIES=1 API_TIMEOUT=300 SQLMAP_TIMEOUT=300 XSS_TIMEOUT=900 cyberpm open
```

A fase CVE inclui Vulnx, da ProjectDiscovery, como ferramenta obrigatória: correlaciona até cinco produtos/versões detectados pelo Nmap com inteligência de CVEs e registra a saída em `10_cves/vulnx.stdout`. Sem Nmap XML ou sem Vulnx instalado, a fase é marcada como incompleta; a seleção da fase CVE inclui Nmap automaticamente. Vulnx pode consultar o serviço da ProjectDiscovery; sem chave, o serviço aplica limites de taxa. Configure `PDCP_API_KEY` ou `vulnx auth` para o serviço quando necessário. `VULNX_MAX_QUERIES` aceita de 1 a 10 (padrão 5), `VULNX_TIMEOUT` define o limite de consulta (padrão 90s) e `CVE_TIMEOUT` o limite da fase (padrão 150s). Referências de CVE indicam possível relação com produto/versão; não confirmam que o alvo esteja vulnerável.

Depois da consulta Vulnx, a fase também reúne referências a CVEs presentes nas evidências locais por até 30 segundos. O resumo completo fica em `10_cves/resumo.txt`, com fontes consultadas, limites e cobertura parcial.

O valor `0` remove o limite total de Nmap/Nuclei. Os limites das outras fases e o timeout de cada requisição do Nuclei continuam aplicáveis. Execuções interrompidas são resultados parciais; saída vazia não comprova ausência de serviços ou vulnerabilidades. Os achados do Nuclei ficam em `09_vulns/nuclei.txt` e no painel **Achados**, com link para a evidência. Confira `nuclei.stderr` e `nuclei.exec.txt` quando houver erro; cada detecção ainda precisa de validação manual.

Para revisar subdomínios, use **Subdomínios** na barra lateral, selecione os hosts autorizados e confirme o escopo. A execução em sequência aplica o perfil Bug Bounty a cada host; ele inclui crawl, JavaScript, API, parâmetros, Nuclei, SQLmap e Dalfox. O inventário permanece em `01_recon/subs.txt`; os resultados de API, SQLmap e XSS ficam nas pastas de suas fases. A revisão passiva de API testa GET/OPTIONS em até 24 rotas; métodos de alteração continuam exigindo um plano explícito com dados de teste.

A descoberta salva endpoints e métodos de JavaScript, formulários e contratos OpenAPI em `06_api/operacoes.tsv`. Parâmetros opcionais de consultas GET documentados em OpenAPI/Swagger entram também nos candidatos de SQLmap e XSS. Referências dinâmicas de JavaScript podem exigir análise manual. A revisão automática faz GET/OPTIONS em uma amostra de candidatos; o inventário completo não significa que todas as operações foram executadas. Atualização de recurso usa PUT ou PATCH; `UPDATE` não é método HTTP.

POST, PUT, PATCH e DELETE podem ser executados com um plano JSON explícito de rotas e dados de teste. Exemplo de `plano-api.json`, usando um registro descartável previamente criado no ambiente de teste:

```json
[
  {"method": "GET", "url": "/api/registros/registro-de-teste", "expected_status": [200]},
  {"method": "POST", "url": "/api/registros", "json": {"nome": "teste descartável"}, "expected_status": [201]},
  {"method": "PATCH", "url": "/api/registros/registro-de-teste", "json": {"nome": "teste alterado"}, "expected_status": [200, 204]},
  {"method": "DELETE", "url": "/api/registros/registro-de-teste", "expected_status": [200, 204]}
]
```

Primeiro abra com `API_REQUEST_PLAN=/caminho/plano-api.json cyberpm open`: as operações do plano serão registradas como **planejadas, não executadas**. Para executar exatamente essas requisições durante a fase de API:

```bash
API_REQUEST_PLAN=/caminho/plano-api.json API_EXECUTE_PLAN=1 cyberpm open
```

As URLs do plano devem permanecer na mesma origem do alvo, com identificadores concretos e sem placeholders. O sistema não cria IDs nem encadeia automaticamente a resposta do POST ao DELETE. Não segue redirecionamentos e não grava corpos ou cabeçalhos de autenticação no relatório. Confira o código HTTP, a sessão e o resultado esperado em `06_api/api_resultados.tsv`; um status esperado sozinho não comprova segurança ou vulnerabilidade.

## Recursos e evidências disponíveis

Selecione um candidato na tela **JS & Segredos** para ver arquivo coletado, linha, coluna e URL de origem. Auditorias antigas mostram o arquivo e a linha disponíveis; execute novamente a fase 6 para obter coluna/URL. Corrija o código-fonte ou a configuração do site e publique novamente; a cópia em cyberpm-out é apenas uma evidência local.

- **Instalação no Kali:** ao iniciar a varredura, verifica as ferramentas e tenta instalar as ausentes via apt/Go; Vulnx é instalado pelo módulo oficial Go da ProjectDiscovery. Retire.js usa npm com prefixo `~/.local`. O índice apt é atualizado uma vez. Desmarque “Não instalar ferramentas” para habilitar isso. Sem privilégios, execute `sudo -v` no terminal antes de `cyberpm open`; em sessão gráfica, pkexec pode solicitar a senha do sistema. Falhas de rede, pacotes indisponíveis e falta de privilégio ficam em `00_dependencias/status.tsv` e `instalacao.log`. Docker/ZAP são integrações opcionais já instaladas e não são provisionadas automaticamente.
- **APIs:** a fase 7 executa GET e OPTIONS em até 24 URLs do host, com limite de tamanho/tempo, sem seguir redirecionamentos. Prioriza rotas GET declaradas em OpenAPI que não exigem parâmetros; não inventa IDs ou corpos para POST/PUT/DELETE. Autenticação configurada é reaproveitada. Status, tempo, tipo de conteúdo, estrutura JSON e cabeçalhos CORS ficam em `06_api/api_resultados.tsv` e no relatório HTML. Respostas privadas e tokens não são copiados para esse resumo.
- **Portas:** a fase 2 salva `02_portas/portas.json`. O botão “Portas descobertas” na coluna esquerda permite escolher portas após a execução. A revisão coleta serviços, banners, cabeçalhos HTTP, certificados e chaves públicas SSH; o resultado fica em `02_portas/port_review.txt` e atualiza o relatório. Ao reabrir o programa, os resultados anteriores não são carregados automaticamente; as evidências permanecem na pasta de resultados.
- **Login:** use a URL real da requisição de autenticação, não apenas a página visual. Configure formato `json` ou `form`, nomes dos campos (ex.: `email`/`password` ou `username`/`pass`), campos extras em JSON e, se necessário, campo CSRF. Formulários reaproveitam cookies e campos ocultos. Para HTML, configure um texto exclusivo da página autenticada em “Marcador de sucesso”. HTTP 200/302 sozinho não confirma login. Há limite de 50 senhas para uma conta, intervalo de um segundo e parada em sucesso indicado, bloqueio ou erro de configuração. Wordlists são limitadas a 50 senhas, lendo no máximo 500 linhas; senhas não entram nos logs. CAPTCHA, MFA e formulários dependentes de JavaScript precisam do login manual no navegador.
- **Dados sensíveis:** `18_ident/dados_sensiveis_mascarados.tsv` reúne tipos de exposição, arquivo, linha e referência; há também uma versão JSON. Verifica CPF por checksum, e-mails, atribuições de senha/segredo, padrões de chave e JWT. Limita a leitura a 2 MB por arquivo e 2.000 candidatos; valores encontrados são exibidos completos. Isso não confirma vazamento nem coleta bancos de credenciais externos. Arquivos de evidência baixados devem permanecer privados.
- **Diagnósticos:** `fases_status.tsv` registra duração/código de cada fase; `ferramentas.tsv` registra os comandos limitados. Um timeout pode deixar resultados parciais, que precisam ser revisados. Arjun/testssl/Retire.js são omitidos no modo Rápido.
- **Limpeza local:** o botão “Limpar resultados locais” apaga, após confirmação, apenas a pasta do site selecionado dentro de `cyberpm-out` e limpa os painéis. Fica bloqueado durante testes. Não apaga configurações, logs do sistema, do servidor, arquivos enviados ao Telegram ou cópias externas.

### Verificação local

```bash
python3 -B -m unittest discover -s tests -v
bash tests/test_shell.sh
```

Os testes usam servidor HTTP local e dados fictícios; não varrem sistemas externos. As integrações apt/npm e as ferramentas reais devem ser verificadas no Kali com um alvo autorizado.

## Documentação

- [Política de segurança](SECURITY.md)
- [Como contribuir](CONTRIBUTING.md)
- O orquestrador usa `$CYBERPM_OUT`, ou `${XDG_DATA_HOME:-$HOME/.local/share}/cyberpm/out` por padrão. `--out DIR` define outro diretório.
- Use `cyberpm.sh exemplo.test --scope escopo.txt` para validar o domínio de entrada contra os domínios e subdomínios do arquivo. Essa opção valida cada alvo de entrada. As ferramentas de coleta podem consultar serviços externos.
- O verificador também aceita `--scope FILE`. Um arquivo vazio bloqueia todos os alvos. Os códigos de saída são `0` para conclusão, `2` para configuração inválida (inclusive entradas acima de 8 MiB) e `3` quando a política `--fail-on` encontra um resultado correspondente.

- [Tutorial de configuração do Telegram](docs/TELEGRAM.md)
- [Como capturar imagens reais da interface](docs/CAPTURAS.md)
- [Guia de publicação no GitHub](docs/PUBLICAR_NO_GITHUB.md)
- [Histórico de versões](CHANGELOG.md)
- [Licença MIT](LICENSE)

## Segurança e responsabilidade

Use apenas em ambientes próprios ou expressamente autorizados. Respeite o escopo e os limites de tráfego acordados. Revise manualmente os alertas antes de classificá-los como falhas confirmadas. Antes de enviar alterações ao GitHub, confira `git status` e `git diff --cached` para não publicar credenciais, tokens, cookies, relatórios ou dados privados.

A revisão de portas consulta capacidades SMTP (25/465/587), IMAP (143/993) e POP3 (110/995) quando essas portas estão no inventário e são selecionadas. Não envia mensagens nem tenta autenticação. Falhas do Nmap aparecem no log da interface e em port_review.stderr. A descoberta Nmap aceita alvos IPv6 literais.

## Diagnóstico reutilizável de bancos

O módulo `database_review.py` verifica conectividade TCP para MySQL, PostgreSQL,
SQL Server e MongoDB. O nome do banco indica o serviço esperado: conexão TCP
não confirma protocolo, versão, TLS, permissões ou vulnerabilidade.
SQLite recebe uma verificação local de integridade em modo somente leitura.
Não há tentativa de senha, exploração ou alteração de dados.

```bash
python3 database_review.py --engine mysql --host 127.0.0.1 --output mysql.json
python3 database_review.py --engine postgresql --host 127.0.0.1
python3 database_review.py --engine sqlserver --host 127.0.0.1
python3 database_review.py --engine mongodb --host 127.0.0.1
python3 database_review.py --engine sqlite --file /caminho/projeto/banco.db
```

Use `--port` para uma porta personalizada e `--timeout` entre 0 e 30 segundos
(exclusive zero). A resolução DNS depende do resolvedor do sistema e pode
ultrapassar o timeout de conexão. SQLite limita trabalho da consulta via progress
handler; esse limite não interrompe uma operação de disco bloqueada pelo sistema.
Códigos de saída: 0 para TCP acessível/integridade básica aprovada, 1 para problema
observado, 2 para configuração/arquivo inválido.

Cada resultado inclui localização, método, evidência, parâmetros de reprodução,
orientação de correção e declaração sobre exploração demonstrada. Nenhum destes
checks confirma exploração. Reexecute com os parâmetros de `reproduce` para
reproduzir a observação. Porta acessível só é problema de exposição quando o acesso
contraria a política do projeto. Erro de conexão não comprova vulnerabilidade.
No Cyberpm, a revisão de portas gera `02_portas/database_review.json` para as portas
padrão selecionadas (3306, 5432, 1433, 27017), disponível nas evidências da fase 2.
O comando separado permite diagnosticar serviços em portas personalizadas.


### Login pelo navegador

![Diálogo de login com uma conta de teste](docs/images/login-real.png)

O botão **Abrir login no navegador** abre a página de autenticação do host selecionado para entrada manual.

### Teste de senhas: como preencher

1. Preencha o Alvo e copie a URL da requisição POST de login na aba Rede/Network do navegador.
2. Informe uma conta de teste e até 50 senhas candidatas, uma por linha. Uma wordlist é um arquivo contendo essas senhas.
3. Copie os nomes dos campos enviados no POST (por exemplo, email/password) e escolha json ou form.
4. Para resposta HTML, informe um texto exclusivo da área autenticada no Marcador de sucesso. Configure CSRF/campos extras conforme o formulário real.
5. Clique em Testar senhas e consulte o log e 20_brute/login_resultados.json. HTTP 200/302 sozinho não confirma autenticação.

O teste é separado da varredura: selecionar a fase 29 não inicia tentativas automaticamente. Há intervalo de um segundo e parada em sucesso indicado, bloqueio ou erro. Pode bloquear a conta. CAPTCHA/MFA exigem login manual. A seção Acesso às páginas protegidas reaproveita uma sessão; ela tem outra finalidade.

### MAC e IP no Kali

Selecione a interface correta antes da operação. Requer iproute2, macchanger e, para DHCP, dhclient (pacote isc-dhcp-client quando disponível na distribuição), além de privilégios via pkexec/sudo. O log mostra código de saída e estados antes/depois. A troca de MAC tenta reativar uma interface originalmente ativa mesmo se houver falha. A renovação DHCP pode manter o mesmo endereço; não garante troca de IP público. As operações podem interromper a conexão e dependem de suporte do adaptador/gerenciador de rede. Foram verificadas com testes simulados; a alteração real ainda precisa ser validada no Kali.


### Novidades da v1.2.5

O programa inicia sem carregar resultados anteriores. Portas, Achados e JS & Segredos não selecionam automaticamente a pasta da última análise; as evidências continuam no disco. Há um botão Achados no topo direito, ao lado do contador, e avisos visuais/sonoros ao encerrar a execução ou o teste de senhas (o som depende das configurações do sistema).

Ao revisar portas, o log mostra um resumo interpretado, também salvo em `02_portas/port_summary.txt` e incluído no HTML. O resumo distingue inventário de vulnerabilidade confirmada e informa método, evidência, reprodução, orientação de correção e limites da coleta. XML ausente ou incompleto gera avaliação inconclusiva.


### Organização das fases

Os IDs públicos 1–29 permanecem estáveis. As funções e pastas internas usam numeração histórica, traduzida por LEGACY_BY_NEW: por exemplo, a fase pública 12 usa phase_16 e 16_privacidade. Essa diferença não muda a ordem de execução.

| Onde fica | Novidade |
| --- | --- |
| Configuração da auditoria | `--scope` valida os alvos de entrada de todas as fases. A configuração da saída vale para a execução inteira. |
| Fase 7 · Descoberta de API | Inventário de rotas e respostas da API. A fase 13 registra os métodos declarados pela URL base. |
| Fase 9 · Exposição de informações | `cyberpm revisar-exposicao --input capturas.json --out relatorio/superficies` revisa capturas HTTP locais. O JSON de entrada é uma lista de objetos com `url`, `status` e `body`. A revisão grava JSON e TSV com observações informativas. |
| Relatório | `cyberpm exportar-sarif /caminho/achados.tsv --target exemplo.test -o cyberpm.sarif` converte os achados de uma execução já salva. |


- 1–4: reconhecimento, portas, tecnologias e coleta de URLs.
- 5–8: código, JS, APIs e parâmetros; JS vem antes da análise de APIs.
- 9–15: exposição, DNS/login, cabeçalhos, métodos, TLS e scanner.
- 16: pesquisa Vulnx por versões detectadas pelo Nmap e inventário de CVEs citadas por Nuclei, Retire.js e TLS.
- 17–19 e 21–26: testes específicos e heurísticas, conforme os recursos instalados.
- 27–29: inventário de identificadores, orientação de validação de contas e indicação do teste manual de senhas.
- 20: revisão básica de autorização executada por último, uma única vez, quando selecionada ou incluída pelas fases 27/28. Não valida automaticamente contas nem permissões entre usuários.

O modo Rápido usa 1,2,3,4,5,6,7,8,9,15; Completo e Profundo compartilham a seleção de fases atual. Uma seleção personalizada no Cyberpm substitui a seleção do modo. Selecionar fases isoladas não executa automaticamente todas as dependências: por exemplo, os inventários de parâmetros/redirect/SSRF dependem das URLs da fase 4, takeover depende da fase 1, e SQLi/XSS dependem dos parâmetros da fase 8. Verifique os arquivos e o contexto da execução.

O log registra a ordem planejada. Falhas com código diferente de zero aparecem como Falha/parcial no Cyberpm e afetam o resultado final. Conclusão de uma etapa não significa que ela confirmou uma vulnerabilidade ou que todas as ferramentas opcionais foram executadas.

Os valores encontrados pelo inventário ficam visíveis integralmente na coluna Valor, com arquivo, linha e coluna. Isso inclui senhas, tokens, chaves e CPF. Esta mudança vale para novas coletas; relatórios antigos não são reescritos automaticamente. Relatórios HTML e arquivos enviados ao Telegram podem conter esses valores completos. Os nomes dados_sensiveis_mascarados.tsv/json são legados, mantidos por compatibilidade; novas coletas nesses arquivos não mascaram valores.


Na v1.2.7, Iniciar teste fica ao lado e antes de Testar login. Passe o mouse sobre uma fase para consultar as ferramentas previstas; isso não confirma que elas estão instaladas.

## Subdomínios, WordPress e logs

Abra **Subdomínios** para consultar os ativos das análises salvas. Busque por host, IP ou fonte de descoberta. Selecione um ativo para ver os endereços IPv4 e IPv6 observados, marcar o escopo e registrar a revisão. As marcações ficam salvas entre sessões. **Abrir análise salva** abre o relatório selecionado no histórico do ativo. Cada IP tem sua própria marcação de escopo.

Marque **WPScan** e inclua a fase 3 para executar inventário de WordPress, plugins e temas com detecção passiva. O WPScan é instalado quando ausente, respeitando “Não instalar ferramentas”. O tempo máximo é de 180 segundos. Consulte `03_tech/wpscan.stdout` e `wpscan.stderr`, também incluídos no relatório. A detecção passiva pode deixar componentes sem identificar; dados de vulnerabilidades dependem de token/API configurados no próprio WPScan. Não são executados testes de senhas pelo WPScan.

Os logs usam roxo para fases, azul para informações, verde para sucesso, amarelo para avisos, vermelho para erros e achados altos/críticos e rosa para outros achados. O texto original é preservado para cópia.

## Revisão de respostas das APIs

Na fase 7, automaticamente em todos os modos, o sistema verifica GET/OPTIONS em até oito URLs dentro da origem autorizada. Quando uma sessão é configurada, compara também uma requisição GET anônima. Categorias de campos potencialmente sensíveis e indícios de erros internos são registrados sem salvar os valores retornados no relatório da revisão. Campos presentes e HTTP 200 isoladamente não confirmam exposição indevida.

Para OpenAPI com parâmetro de consulta `cpf` declarado em uma operação GET, executa até quatro casos usando somente `22222222` e `22222222222` (ambos inválidos). Não preenche outros parâmetros obrigatórios, não inventa IDs e não gera CPFs válidos. Registra rejeição de entrada, recusa de acesso ou necessidade de revisão. O teste é omitido quando não há rota documentada compatível.

Rotas candidatas de recuperação de senha são identificadas para revisão com contas de teste. A varredura não executa POST de recuperação, não envia e-mails/SMS e não testa tokens. A coleta para em HTTP 429. Saídas detalhadas: `06_api/api_resultados.json` e `.tsv`, incluídas nos detalhes e relatórios. A fase tem limite total de 150 segundos e pode terminar com resultados parciais.

## Abertura ASCII e Telegram

A abertura usa a arte fornecida pelo usuário, convertida em `assets/startup_ascii.txt`, e um botão **Iniciar**. Não há frase abaixo da arte. Ao clicar em Iniciar, aparece o painel principal de duas colunas, com campo do site, ações, fases e logs. O comando `cyberpm --banner` exibe a arte no terminal. Na interface, ela ocupa a abertura e não fica sobre os botões ou logs da auditoria.

Quando o Telegram está habilitado/configurado, o início da auditoria envia somente uma mensagem curta com alvo, versão e modo, sem arte ASCII. A resposta da API é verificada; erros aparecem no log sem divulgar o token. O arquivo ASCII pode ser substituído por outra arte de tamanho compatível.

## Migração para Cyberpm

O repositório agora é **Luistn/Cyberpm**, o comando é **cyberpm**, o executor é **cyberpm.sh** e a interface é **cyberpm_gui.py**. Para uma instalação antiga, entre na pasta que já existe e execute:

```bash
git remote set-url origin https://github.com/Luistn/Cyberpm.git
git pull --ff-only
bash instalar.sh
hash -r
cyberpm open
```

O instalador remove somente o atalho antigo que aponta para essa mesma instalação. Preferências e Telegram antigos em `~/.config/pentest-gui` continuam sendo lidos quando ainda não há configuração em `~/.config/cyberpm`. Resultados anteriores em `pentest-out` permanecem no disco; novas auditorias usam `cyberpm-out`. A aba de consultas pessoais OSINT foi removida.

### Reinício após atualizar de uma versão antiga

Se a atualização informar que não conseguiu abrir o antigo arquivo `cyberops`, a instalação pode ter concluído normalmente. Execute:

```bash
hash -r
~/.local/bin/cyberpm open
```

A v1.4.1 inclui uma ponte interna para o reinício solicitado por atualizadores antigos. O comando instalado continua sendo `cyberpm`.

### Interface e teste automático de APIs

A abertura mostra somente o desenho ASCII, o nome do sistema e o botão **Iniciar**, sem frase abaixo da arte. Iniciar abre a tela principal no layout de duas colunas: ações compactas na fileira superior; campo de site/domínio e autenticação à esquerda; progresso, fases e logs à direita. As telas extras de Central de auditoria e importação manual de contrato foram retiradas.

Informe o site e clique em **Iniciar teste**. A fase 7 descobre documentos OpenAPI/Swagger e rotas candidatas no próprio site e nos JavaScripts coletados. Em seguida, executa automaticamente GET/OPTIONS, comparação de acesso quando há sessão e casos de CPF inválido quando o contrato descoberto declara parâmetro compatível. Não é necessário importar arquivo de API. Rotas de API têm prioridade sobre páginas de documentação. Uma seleção personalizada precisa incluir a fase 7. Há limites de requisições e tempo; descoberta e resposta HTTP não garantem cobertura de todos os endpoints.

Os botões Iniciar teste, Parar, Fases, Achados, Relatório e Testar login ficam na mesma fileira compacta, com WPScan ao lado e desmarcado por padrão. JS & Segredos e Subdomínios ficam lado a lado; Portas e Limpar resultados também.

## Precisão e cobertura da auditoria (v1.4.4)

- Nmap salva XML, estados de portas e registro da execução em `02_portas`. XML ausente/incompleto é inconclusivo; portas filtradas não são fechadas. A coleta cobre as 1000 portas TCP mais comuns, não todas as 65535 portas nem UDP.
- Katana usa profundidade 2/3/5 em Rápido/Completo/Profundo. O limite de tempo ainda pode deixar páginas sem descobrir.
- Nuclei recebe a lista de URLs coletadas no mesmo host; o limite padrão de 900s (configurável por NUCLEI_TIMEOUT) indica cobertura parcial se atingido, não ausência de falhas.
- SQLmap respeita o limite total de tempo descrito abaixo, com cobertura parcial quando houver candidatos pendentes. Dalfox percorre as URLs com parametros no modo Completo/Profundo; Rapido limita Dalfox a 5 URLs. Evidencias por URL: `11_sqli/cobertura.tsv` e `13_xss/cobertura.tsv`.
- O parser HTML encontra scripts com aspas simples/duplas, módulos e URLs sem extensão. HTTP 403/429 não é tratado como conteúdo normal do site. Downloads de HTML não são analisados como JavaScript.
- Tor/AnonSurf e bloqueios do servidor podem impedir a coleta. O sistema não desliga o anonimato automaticamente. Proxychains selecionado mas ausente impede iniciar a execução; mudanças de rede pela interface são bloqueadas durante auditorias.
- URLs não descobertas, formulários POST, páginas autenticadas sem sessão e análises específicas de lógica de negócio não estão automaticamente cobertos. Logs vazios não comprovam segurança; revisar falhas e evidências.
- Telegram identifica o início com **INÍCIO INVASÃO**, seguido de alvo e modo.

Em falhas/timeouts, procure `REPRODUZIR` no log para copiar o comando. Execute no mesmo diretório e na mesma configuração de rede/proxy; credenciais são substituídas por variáveis. Os arquivos `.exec.txt` guardam comando, horários, código e tamanho das saídas.

## Abertura e relatórios na v1.4.5

O comando `cyberpm` verifica a release oficial e instala automaticamente uma versão nova antes de abrir a interface. O terminal não imprime ASCII automaticamente. `--sem-verificar-atualizacao` permite pular a consulta nesta execução, e `--banner` continua sendo uma opção explícita para mostrar a arte. Ajuda e versão não consultam a rede.

A consulta usa a API oficial com timeout de 8 segundos; se falhar, tenta a página oficial da release. Falhas são mostradas no terminal. Instalação sem Git, alterações locais e histórico divergente continuam impedindo a atualização para preservar os arquivos do usuário; nenhuma alteração local é descartada automaticamente.

O relatório HTML explica cada resultado: observação, possível impacto, reprodução controlada, correção, reteste e evidência. Inventário e coleta bloqueada não são apresentados como exploração confirmada.

## Execuções e painel de log na v1.5.0

- A área de log ocupa mais espaço e tem divisor vertical ajustável em relação à lista de fases. Há rolagem horizontal e vertical. **Limpar log** remove somente as mensagens exibidas; inventários, arquivos e mensagens de fase usadas no relatório permanecem preservados.
- Cada execução é salva em uma nova pasta `cyberpm-out/DOMINIO_DATA_PID`, evitando mistura com varreduras anteriores. O caminho aparece na interface e no log.
- Antes das fases, um GET limitado verifica o transporte, com tempos de DNS/TCP/TLS e IP observado em `00_conexao/estado.json`. A verificação segue a rede/proxy atual e não desativa AnonSurf. Não valida confiança do certificado nesse pré-teste, pois usa o mesmo comportamento `curl -k` das coletas existentes.
- Sem resposta HTTP, as fases web são marcadas como não executadas em vez de repetir dezenas de timeouts; reconhecimento, portas e análises independentes podem continuar. Isso não corrige a rede do Kali nem confirma bloqueio por Tor. Reinicie uma nova varredura após recuperar o acesso.
- Qualquer resposta HTTP, inclusive 403/405, demonstra transporte disponível e permite prosseguir. Acesso a conteúdo e vulnerabilidade continuam exigindo validação específica.
- O relatório separa fases encerradas, processadas sem erro, não executadas e com falha/resultado parcial. Processada sem erro não significa teste de segurança completo.
- Falhas de WPScan/ZAP e timeouts de fontes do crawler não são mais ocultados como sucesso da fase. URLs parciais continuam preservadas. CNAME vazio não gera mais falha falsa no inventário de takeover.

## Limite de tempo da etapa SQLi

A fase 17 seleciona no maximo 5 URLs em todos os modos, com ate 30 segundos por URL e 90 segundos no total. Arquivos estaticos e consultas sem parametros nome=valor sao excluidos da amostra. Variacoes da mesma rota e conjunto de parametros nao sao repetidas. A etapa para apos tres timeouts consecutivos. O encerramento pode levar mais tres segundos para finalizar o processo. O inventario completo fica em `11_sqli/candidatos.txt`, a amostra em `selecionados.txt`, a cobertura em `cobertura.tsv` e o motivo da parada em `interrupcao.txt`. Cobertura parcial nao indica ausencia de vulnerabilidades.

Os comandos `REPRODUZIR no terminal` sao diagnosticos opcionais quando uma ferramenta falha; nao e preciso executar cada comando para continuar. Falhas de transporte tornam a coleta inconclusiva.

## Relatorio completo e copia

O HTML inclui os inventarios completos das 29 fases, os logs disponiveis e os diagnosticos sem cortes de linhas. URLs HTTP/HTTPS e rotas de endpoints sao clicaveis. A selecao de texto e independente da area de transferencia para permitir copias repetidas nas janelas.

## Pular fases pela interface

Clique em Pular, na coluna Acao ao lado de cada fase. Antes de iniciar, a fase e retirada da selecao. Durante a execucao, uma fase pendente e ignorada; a fase atual tem seus processos encerrados e a fila continua. Evidencias parciais sao preservadas e o pulo e registrado em fases_status.tsv e no HTML. O botao Parar continua interrompendo a execucao inteira.

## Controle e confiabilidade nas 29 fases

Cada fase tem limite total de 120s no Rapido, 240s no Completo ou 360s no Profundo, alem dos limites internos menores (SQLi continua em 90s). Apos falha de uma fase web, uma nova verificacao de transporte decide se as proximas fases web devem ser suspensas. A coleta de exposicao para apos tres falhas consecutivas de transporte. O HTML mostra situacao, duracao e motivos por fase, com links relativos para arquivos e pastas da mesma execucao. As verificacoes nao mudam o IP nem contornam restricoes de acesso.


### Scan PHP independente

O botão **Scan PHP…** abre uma janela ligada ao módulo `php2shell.py` da pasta atual, sem iniciar as fases da auditoria. O alvo do painel principal já aparece preenchido. Informe uma URL por linha (até 50), acompanhe cada requisição e os resultados, use **Parar**, **Copiar resultados** ou **Exportar JSON**.

O modo inicial faz fingerprint por GET. A opção **Incluir teste leve de upload_progress** habilita os POSTs multipart do módulo; nenhum PoC externo é iniciado pela janela. O cliente valida TLS, não segue redirecionamentos e restringe requisições à mesma origem, com timeout de até 8 segundos por requisição e orçamento de 60 segundos por URL para iniciar novas requisições. Cancelamentos e falhas preservam os resultados parciais. A janela exibe o veredito e as evidências retornados pelo módulo local; esses resultados não comprovam execução de código. A triagem anterior por HEAD continua disponível internamente em `php_cve_window.py`.

A triagem compara versões anunciadas em cabeçalhos com as correções PHP 8.2.35, 8.3.36, 8.4.27 e 8.5.12, conforme o [aviso oficial PHP de 21/10/2026](https://www.php.net/archive/2026.php). Versões ocultas, ambíguas, não estáveis ou fora desses ramos resultam em **INCONCLUSIVO**. Cabeçalhos são indícios: pacotes com backports devem ser conferidos com o fornecedor e a versão deve corresponder ao PHP que atende a URL. Não executa exploits, não envia uploads e não confirma execução remota de código. Resultados deste painel são independentes do relatório das fases.

### Entender e copiar o resultado do Scan PHP

O início de cada resultado apresenta a conclusão em português, o motivo e o próximo passo. **INCONCLUSIVO** significa que o scan não conseguiu determinar se há vulnerabilidade; respostas HTTP 401/403/429, versão oculta e coleta parcial não equivalem a um resultado seguro. **POTENCIALMENTE AFETADO** ou **INDÍCIOS DE EXPOSIÇÃO** requerem validação. **CORREÇÃO INDICADA PELA VERSÃO** se refere ao banner e à tabela do módulo, sem comprovar a segurança de toda a aplicação.

**Copiar resultados** envia todo o texto para a área de transferência do sistema e informa a quantidade de caracteres. **Ctrl+C** copia a seleção, ou todo o resultado se não houver seleção; **Ctrl+A** seleciona o conteúdo. No Windows, a cópia usa a API do sistema para evitar uma falha do Tk; no Kali, usa a área de transferência nativa do Tk. Exportar JSON preserva o veredito técnico, as evidências e os códigos HTTP por requisição.
