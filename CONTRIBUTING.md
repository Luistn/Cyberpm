# Contribuindo

Execute as verificações locais antes de abrir um PR.

```bash
xvfb-run -a python3 -B -m pytest tests
bash tests/test_shell.sh
shellcheck -S warning -x cyberpm.sh instalar.sh desinstalar.sh
ruff check sarif_export.py ui/
```

- Prefira a biblioteca padrão de Python. Justifique novas dependências no PR.
- Em Bash, prefira `printf`, use variáveis locais e proteja expansões com aspas.
- Use `bounded_tool` para respeitar o orçamento de execução e registrar evidências.
- Atualize `PHASE_TOOLS`, `PHASE_PURPOSES` e o README ao alterar o plano de fases.
- Exclua saídas de auditoria, configurações locais e credenciais dos commits.
- Escreva mensagens de commit no formato `tipo(escopo): descrição`.
