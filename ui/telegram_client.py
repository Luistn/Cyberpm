"""Envia mensagens de texto ao Telegram."""

import json
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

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
