# -*- coding: utf-8 -*-
"""Testes do leitor de RCE (sem rede)."""

import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from rce_reader import classify, marker_hits, read, strip_payload, to_rows  # noqa: E402


def test_marcador_fora_da_reflexao_confirma():
    finding = read("<pre>\nCYBERPMABC\n</pre>", payload=";echo CYBERPMABC;", marker="CYBERPMABC")
    assert finding["verdict"] == "RCE_CONFIRMED"
    assert finding["confidence"] == "alta"


def test_marcador_so_na_reflexao_e_reflexao():
    finding = read("<p>eco: ;echo CYBERPMABC;</p>", payload=";echo CYBERPMABC;", marker="CYBERPMABC")
    assert finding["verdict"] == "REFLECTION"


def test_reflexao_escapada_nao_confirma():
    body = "eco: ;echo CYBERPMABC;"
    assert strip_payload(body, ";echo CYBERPMABC;").find("CYBERPMABC") == -1


def test_marcador_escapado_em_html_nao_confirma():
    finding = read("eco: &quot;;echo CYBERPMABC;&quot;",
                   payload=";echo CYBERPMABC;", marker="CYBERPMABC")
    assert finding["verdict"] == "REFLECTION"


def test_saida_de_id_confirma_sem_payload():
    finding = read("uid=33(www-data) gid=33(www-data) groups=33(www-data)")
    assert finding["verdict"] == "RCE_CONFIRMED"


def test_passwd_confirma():
    assert read("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:\n")["verdict"] == "RCE_CONFIRMED"


def test_windows_whoami_confirma():
    assert read("nt authority\\system\r\n")["verdict"] == "RCE_CONFIRMED"


def test_erro_de_shell_e_indicio():
    finding = read("/bin/sh: 1: png: not found")
    assert finding["verdict"] == "EXECUTION_LIKELY"


def test_php_warning_de_system_e_indicio():
    assert read("PHP Warning: system() has been disabled")["verdict"] == "EXECUTION_LIKELY"


def test_bloqueio_e_inconclusivo():
    assert read("", payload=";id;", marker="CYBERPM", status=403)["verdict"] == "INCONCLUSIVE"


def test_corpo_vazio_sem_payload_e_inconclusivo():
    assert read("   \n")["verdict"] == "INCONCLUSIVE"


def test_sem_sinal():
    assert read("<html><body>ok</body></html>", payload=";id;", marker="CYBERPM")["verdict"] == "NO_SIGNAL"


def test_blind_por_tempo():
    finding = read("{\"status\":\"executado\"}", payload="; sleep 3;", marker="CYBERPM", elapsed=3.2)
    assert finding["verdict"] == "RCE_LIKELY_BLIND"


def test_classify_respeita_bloqueio_antes_do_marcador():
    verdict, _ = classify({"marker": [{"label": "m"}]}, reflected=False, blind=False,
                          blocked=True, empty=False)
    assert verdict == "INCONCLUSIVE"


def test_marker_hits_registra_linha_e_coluna():
    hits = marker_hits("a\nbb CYBERPM x", "CYBERPM")
    assert hits[0]["line"] == 2
    assert hits[0]["column"] == 4


def test_to_rows_estrutura():
    rows = dict(to_rows({"verdict": "RCE_CONFIRMED", "severity": "critical", "reflected": True}))
    assert rows["Veredito"] == "RCE_CONFIRMED"
    assert rows["Reflexao"] == "sim"
