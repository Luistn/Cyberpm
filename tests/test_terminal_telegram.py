import json
import os
from pathlib import Path
import runpy
import sys
from unittest.mock import call, patch

from ui import telegram_client


CLI = Path(__file__).resolve().parents[1] / 'cyberpm'


def test_alvo_notifies_and_preserves_scan_exit_code():
    with patch.dict(os.environ, clear=True), \
            patch.object(sys, 'argv', ['cyberpm', '--alvo', 'example.invalid']), \
            patch.object(telegram_client, 'notify_terminal') as notify:
        def run_scan(*args, **kwargs):
            notify.assert_called_once_with('CyberPM · --alvo · Execução iniciada')
            return 4

        with patch('subprocess.call', side_effect=run_scan):
            assert runpy.run_path(str(CLI))['main']() == 4

    assert notify.call_args_list == [
        call('CyberPM · --alvo · Execução iniciada'),
        call('CyberPM · --alvo · Encerrado com código 4'),
    ]


def test_vm_alias_notifies_for_each_finding_and_completion(tmp_path):
    (tmp_path / 'evidence.txt').write_bytes(b'CTF{fixture_alpha}\nCTF{fixture_beta}\n')
    with patch.object(sys, 'argv', ['cyberpm', '--vm', str(tmp_path), '--prefixo', 'CTF']), \
            patch('ctf_cli.notify_terminal') as notify:
        assert runpy.run_path(str(CLI))['main']() == 0

    assert notify.call_args_list == [
        call('CyberPM · --vm · Inspeção iniciada'),
        call("CyberPM · --vm\nCandidata a flag · 'evidence.txt' · CTF{fixture_alpha} · byte 0."),
        call("CyberPM · --vm\nCandidata a flag · 'evidence.txt' · CTF{fixture_beta} · byte 19."),
        call('CyberPM · --vm · Inspeção concluída'),
    ]


def test_vm_alias_notifies_before_interrupted_inspection(tmp_path):
    finding = "Candidata a flag · 'evidence.txt' · CTF{fixture_alpha} · byte 0."

    def interrupted_report(*args, on_finding, **kwargs):
        notify.assert_called_once_with('CyberPM · --vm · Inspeção iniciada')
        on_finding(finding)
        raise KeyboardInterrupt

    argv = ['cyberpm', '--vm', str(tmp_path), '--prefixo', 'CTF']
    with patch.object(sys, 'argv', argv), \
            patch('ctf_cli.vm_flag_report', side_effect=interrupted_report), \
            patch('ctf_cli.notify_terminal') as notify:
        assert runpy.run_path(str(CLI))['main']() == 130

    assert notify.call_args_list == [
        call('CyberPM · --vm · Inspeção iniciada'),
        call(f'CyberPM · --vm\n{finding}'),
    ]


def test_terminal_config_uses_gui_file_without_mixing_credentials(tmp_path, monkeypatch):
    config = tmp_path / '.config' / 'cyberpm' / 'telegram.json'
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({'token': 'fixture-token', 'chat': 'fixture-chat'}))
    monkeypatch.setattr(Path, 'home', lambda: tmp_path)
    with patch.dict(os.environ, clear=True):
        assert telegram_client.terminal_settings() == ('fixture-token', 'fixture-chat')
        monkeypatch.setenv('TELEGRAM_TOKEN', 'override')
        assert telegram_client.terminal_settings() == ('override', '')


def test_vm_reports_same_flags_for_comma_separated_and_repeated_prefixes(tmp_path, capsys):
    (tmp_path / 'evidence.txt').write_text('CTF{alpha}\nHTB{beta}\nPMERJ{gamma}\n')
    outputs = []
    for options in (['--prefixo', 'CTF, HTB,'], ['--prefixo', 'CTF', '--prefixo', 'HTB']):
        argv = ['cyberpm', '--vm', str(tmp_path), *options]
        with patch.object(sys, 'argv', argv), patch('ctf_cli.notify_terminal'):
            assert runpy.run_path(str(CLI))['main']() == 0
        outputs.append(capsys.readouterr().out)

    assert outputs[0] == outputs[1]
    assert 'Candidatas a flag por arquivo: 2' in outputs[0]
    assert 'CTF{alpha}' in outputs[0]
    assert 'HTB{beta}' in outputs[0]
    assert 'PMERJ{gamma}' not in outputs[0]
