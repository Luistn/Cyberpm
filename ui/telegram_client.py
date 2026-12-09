"""Envia mensagens de texto ao Telegram."""

import json
import os
from pathlib import Path
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from ui import prefs

LIMITE = 3800


def enviar(token: str, chat: str, texto: str) -> tuple[bool, str]:
    if not token or not chat:
        return False, 'token ou chat vazio'
    if len(texto) > LIMITE:
        texto = texto[:LIMITE - 1] + '…'
    data = urlencode({
        'chat_id': chat,
        'text': texto,
        'disable_web_page_preview': 'true',
    }).encode()
    request = Request(f'https://api.telegram.org/bot{token}/sendMessage', data=data)
    for attempt in range(1, 4):
        try:
            with urlopen(request, timeout=15) as response:
                result = json.load(response)
            if isinstance(result, dict) and result.get('ok'):
                return True, 'enviado'
            return False, 'mensagem recusada'
        except HTTPError as exc:
            status = exc.code
            exc.close()
            reason = f'HTTP {status}'
            if status != 429 and not 500 <= status < 600:
                return False, reason
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            reason = type(exc).__name__
        if attempt < 3:
            time.sleep(attempt * 2)
    return False, reason


def terminal_settings() -> tuple[str, str]:
    token = os.environ.get('TELEGRAM_TOKEN', '').strip()
    chat = os.environ.get('TELEGRAM_CHAT', '').strip()
    if token or chat:
        return token, chat

    config = Path.home() / '.config'
    path = config / 'cyberpm' / 'telegram.json'
    if not path.exists():
        path = config / 'pentest-gui' / 'telegram.json'
    saved = prefs.carregar(path)
    saved_token, saved_chat = saved.get('token'), saved.get('chat')
    return (
        saved_token.strip() if isinstance(saved_token, str) else '',
        saved_chat.strip() if isinstance(saved_chat, str) else '',
    )


def notify_terminal(text: str, *details: str) -> None:
    token, chat = terminal_settings()
    if not token or not chat:
        print('[Telegram] Configure e salve o token e o chat na interface do CyberPM.', file=sys.stderr)
        return
    delivered = 0
    for index, message in enumerate((*details, text), 1):
        ok, reason = enviar(token, chat, message)
        if ok:
            delivered += 1
        else:
            print(f'[Telegram] Falha na entrega da mensagem {index} ({reason}).', file=sys.stderr)
    if details:
        print(f'[Telegram] {delivered}/{len(details) + 1} mensagens entregues.', file=sys.stderr)
    elif delivered:
        print('[Telegram] Notificação entregue.', file=sys.stderr)
