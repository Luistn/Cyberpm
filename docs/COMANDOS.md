# Referência de comandos do Cyberpm

Comandos conferidos no código e nas telas de ajuda da release **v1.7.54**. Os exemplos de arquivos são modelos: substitua os caminhos pelos arquivos locais que você quer analisar. A sintaxe abaixo usa o terminal do Kali Linux.

## Instalar e abrir

```bash
sudo apt update
sudo apt install -y git python3 python3-tk bash curl whois dnsutils
git clone https://github.com/Luistn/Cyberpm.git
cd Cyberpm
bash instalar.sh
cyberpm
```

Mantenha a pasta clonada: o comando instalado aponta para ela. Se o comando não estiver no PATH, consulte o passo a passo do [README](../README.md#instalação-no-kali-linux--passo-a-passo).

| Objetivo | Comando | Comportamento |
| --- | --- | --- |
| Abrir o painel | `cyberpm` | Consulta atualização oficial antes de abrir a interface. |
| Abrir explicitamente | `cyberpm open` | Abre a interface e consulta atualização. `cyberpm abrir` é um alias. |
| Abrir sem consulta ao GitHub | `cyberpm --sem-verificar-atualizacao` | Pula a consulta de atualização nessa abertura. |
| Mostrar ajuda | `cyberpm --h` | Também aceita `-h`, `--help` e `--ajuda`. |
| Mostrar a versão | `cyberpm --versao` | Mostra a versão instalada. |
| Atualizar | `cyberpm --atualizar` | Consulta e tenta instalar a release oficial disponível. |
| Mostrar somente a arte | `cyberpm --banner` | Imprime o ASCII e encerra. |

A atualização exige clone Git no remoto oficial, branch `main` e ausência de alterações locais incompatíveis. Uma falha de atualização não autoriza apagar arquivos locais.

Para atualizar manualmente uma instalação existente, entre na pasta onde clonou o projeto:

```bash
git pull --ff-only origin main
bash instalar.sh
```

## Consultar o guia e as ferramentas locais

Estes comandos mostram o catálogo ou a disponibilidade local; não iniciam uma varredura:

```bash
cyberpm bug-bounty --help
cyberpm bug-bounty
cyberpm bug-bounty --nivel 2
cyberpm bug-bounty --ferramentas
```

`--nivel` aceita valores de **1 a 5**. Na interface, o menu **☰ → Guia de ferramentas** oferece a navegação pelo catálogo. O botão **Bug Bounty** da interface tem um fluxo próprio para selecionar e iniciar fases; o subcomando acima é uma consulta ao guia.

## Configurar a execução pelo terminal

Use `cyberpm --h` para consultar `--alvo`, os modos `--rapido`, `--completo`, `--profundo` e a seleção `--fases`. O comando `cyberpm --alvo` sem uma URL abre uma pergunta interativa no terminal; em execução não interativa, a URL é obrigatória.

| Opção | Finalidade |
| --- | --- |
| `--scope ARQUIVO` | Lê o arquivo de domínios autorizados. |
| `--saida PASTA` | Define a pasta de saída da execução. |
| `--sem-instalar` | Desativa a instalação automática de ferramentas nessa execução. |
| `--obs TEXTO` | Salva uma observação local; não inclua credenciais. |
| `--usuario CONTA --pedir-senha` | Autenticação HTTP Basic com senha solicitada sem eco; não equivale a login por formulário. |

Consulte os exemplos de execução e os limites de cada fase no [README](../README.md#comandos-disponíveis). A escolha de fases não comprova que todas foram executadas: confira o estado e a cobertura no relatório.

## Inspecionar evidências locais de CTF e VM

```bash
cyberpm ctf --help
cyberpm ctf vm --help
cyberpm --vm --help
cyberpm --vm /caminho/evidencias --prefixo CTF
cyberpm ctf vm /caminho/evidencias --prefixo CTF
```

`--VM` é um alias de `--vm`. Esses comandos inspecionam evidências fornecidas pelo usuário; não iniciam a VM. Em uma imagem de disco, `--diretorio /CAMINHO` restringe a leitura a um diretório do sistema convidado. Os prefixos podem ser repetidos ou separados por vírgula. A saída identifica candidatas e a evidência de origem; revise o resultado.

## Revisar capturas salvas e exportar resultados

```bash
cyberpm revisar-exposicao --help
cyberpm revisar-exposicao --input capturas.json --out revisao/superficies
cyberpm exportar-sarif --help
cyberpm exportar-sarif achados.tsv --target exemplo.test -o cyberpm.sarif
```

A revisão lê um JSON local com uma lista de objetos contendo `url`, `status` e `body`. O argumento `--out` é um prefixo para os arquivos JSON e TSV. A exportação SARIF converte um `achados.tsv` já existente; ela não executa novamente as ferramentas nem confirma os achados.

## Reparar o navegador integrado

```bash
cyberpm --reparar-navegador
```

Esse comando instala Playwright e Chromium em um ambiente isolado e pode baixar dependências. Use-o quando o login pelo navegador não estiver disponível; ele não inicia autenticação nem captura uma sessão sozinho.

## Onde acompanhar e encontrar a saída

- **Terminal** abre o acompanhamento ao vivo. **Copiar log** copia o texto e **Limpar log** limpa a visualização.
- **Achados**, **JS & Segredos** e **Portas** destacam a disponibilidade de resultados.
- **Relatório** organiza cobertura, diagnósticos e evidências. Guarde o caminho impresso no início da execução.
- Sem `--saida` ou `CYBERPM_OUT`, a saída usa a pasta de dados do usuário (`~/.local/share/cyberpm/out`, ou `$XDG_DATA_HOME/cyberpm/out`). Instalações antigas podem manter arquivos em `cyberpm-out`.

As [capturas atuais](CAPTURAS.md) mostram onde ficam os controles. Para configurar mensagens e envio do HTML, veja [Telegram](TELEGRAM.md).
