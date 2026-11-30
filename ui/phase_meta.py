"""Metadados das fases exibidas na interface."""

PHASES=[
 (1,'Reconhecimento'),
 (2,'Portas e serviços'),
 (3,'Tecnologias e WAF'),
 (4,'Páginas e conteúdo'),
 (5,'Análise de código'),
 (6,'JavaScript e segredos'),
 (7,'Descoberta de API'),
 (8,'Parâmetros'),
 (9,'Exposição de informações'),
 (10,'Subdomínio takeover'),
 (11,'Inventário de logins'),
 (12,'Cabeçalhos de privacidade (URL base)'),
 (13,'Métodos HTTP'),
 (14,'Cabeçalhos e TLS'),
 (15,'Vulnerabilidades'),
 (16,'CVEs identificadas'),
 (17,'SQL Injection'),
 (18,'Candidatos IDOR / BOLA'),
 (19,'XSS'),
 (20,'Revisão básica de autorização (final)'),
 (21,'OWASP ZAP (CLI)'),
 (22,'CORS mal configurado'),
 (23,'Candidatos a redirecionamento'),
 (24,'SSRF (heurística)'),
 (25,'Indícios de template (sem teste LFI)'),
 (26,'Resposta a Host alterado (sem CRLF)'),
 (27,'Coleta de identificadores'),
 (28,'Orientação para validar contas'),
 (29,'Teste de senhas (manual no Cyberpm)')]
ESSENTIAL={1,2,3,4,5,6,7,8,9,15,16}
# Curated phase set for authorized bounty programs; the general audit is unchanged.
BUG_BOUNTY_PHASES={1,2,3,4,6,7,8,9,10,12,13,14,15,16,17,18,19,20,22,23,24,25,26,27,28}
