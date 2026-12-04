"""AES exercises with a supplied key, plus static hints from an enunciado."""
import json
from pathlib import Path
import re
import subprocess
import sys


BLOCK_MODES = ('ECB', 'CBC', 'CTR', 'CFB', 'CFB8', 'OFB', 'XTS')
AUTH_MODES = {
    'GCM': ('AESGCM', 12), 'CCM': ('AESCCM', 12), 'OCB': ('AESOCB3', 12),
    'GCM-SIV': ('AESGCMSIV', 12), 'SIV': ('AESSIV', 0),
}
AES_MODES = BLOCK_MODES + tuple(AUTH_MODES)


def mode_hints(text):
    aliases = {
        'GCM-SIV': r'\b(?:(?:MODE_|AES[-_ ]?)?GCM[-_ ]?SIV)\b',
        'SIV': r'\b(?:MODE_SIV|AES[-_ ]?SIV|SIV)\b',
        'GCM': r'\b(?:MODE_GCM|AES[-_ ]?GCM|GCM)\b',
        'CCM': r'\b(?:MODE_CCM|AES[-_ ]?CCM|CCM)\b',
        'OCB': r'\b(?:MODE_OCB|AES[-_ ]?OCB3?|OCB)\b',
    }
    siv_gcm = aliases['GCM-SIV']
    matches = []
    for name in AES_MODES:
        source = re.sub(siv_gcm, '', text, flags=re.IGNORECASE) if name in ('GCM', 'SIV') else text
        pattern = aliases.get(name, rf'\b(?:MODE_{name}|AES[-_ ]?{name}|{name})\b')
        if re.search(pattern, source, re.IGNORECASE):
            matches.append(name)
    if len(matches) == 1:
        return matches[0], f'Modo citado: {matches[0]}. Confira se a referência corresponde ao criptograma.'
    if matches:
        return None, 'Modos citados: ' + ', '.join(matches) + '. Confira qual deles gerou o criptograma.'
    return None, ('Nenhum modo apareceu claramente no texto. Cole o enunciado ou o trecho que cria a cifra. '
                  'Um criptograma em hexadecimal ou Base64, sozinho, não identifica o modo.')


def _dependencies():
    try:
        from cryptography import exceptions
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes, aead
    except ImportError as exc:
        raise ModuleNotFoundError('Instale python3-cryptography para usar os exercícios AES.') from exc
    return exceptions, padding, Cipher, algorithms, modes, aead


def aes_transform(mode, key_hex, data_hex, iv_hex='', tag_hex='', aad_hex='', pkcs7=False, *, encrypt=False):
    try:
        exceptions, padding, Cipher, algorithms, modes, aead = _dependencies()
    except ImportError as exc:
        system_python = Path('/usr/bin/python3')
        if sys.prefix == sys.base_prefix or not system_python.is_file():
            raise ValueError(str(exc)) from exc
        arguments = (mode, key_hex, data_hex, iv_hex, tag_hex, aad_hex, pkcs7)
        try:
            process = subprocess.run(
                [str(system_python), '-I', str(Path(__file__).resolve())],
                input=json.dumps({'args': arguments, 'encrypt': encrypt}),
                capture_output=True, text=True, check=False, timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise ValueError('Não foi possível usar o AES no Python do sistema.') from error
        if process.returncode:
            raise ValueError(process.stderr.strip() or 'O Python do sistema falhou ao processar AES.')
        return bytes.fromhex(process.stdout)
    key, data, iv, tag, aad = map(bytes.fromhex, (key_hex, data_hex, iv_hex, tag_hex, aad_hex))
    if mode not in AES_MODES:
        raise ValueError('Escolha um modo AES.')
    if not data:
        raise ValueError('Informe os dados em hexadecimal.')
    if mode in ('ECB', 'SIV') and iv:
        raise ValueError('Neste formulário, use o campo IV vazio para ECB e SIV.')
    if mode not in AUTH_MODES and (tag or aad):
        raise ValueError('Tag e AAD se aplicam aos modos autenticados.')
    if pkcs7 and mode not in ('ECB', 'CBC'):
        raise ValueError('Selecione PKCS#7 apenas para ECB ou CBC.')
    try:
        if mode in AUTH_MODES:
            class_name, nonce_size = AUTH_MODES[mode]
            implementation = getattr(aead, class_name, None)
            if implementation is None:
                raise ValueError(f'{mode} não está disponível nesta versão do pacote cryptography.')
            cipher = implementation(key)
            if not nonce_size:
                if tag:
                    raise ValueError('Para SIV, informe a tag junto do criptograma no início dos dados.')
                return cipher.encrypt(data, [aad] if aad else []) if encrypt else cipher.decrypt(data, [aad] if aad else [])
            if mode == 'CCM' and tag:
                cipher = implementation(key, tag_length=len(tag))
            return cipher.encrypt(iv, data, aad) if encrypt else cipher.decrypt(iv, data + tag, aad)

        algorithm = algorithms.AES(key)
        mode_module = modes
        if mode in ('CFB', 'CFB8', 'OFB'):
            try:
                from cryptography.hazmat.decrepit.ciphers import modes as mode_module
            except ImportError:
                pass
        mode_class = getattr(mode_module, mode)
        cipher = Cipher(algorithm, mode_class() if mode == 'ECB' else mode_class(iv))
        if encrypt and pkcs7:
            context = padding.PKCS7(128).padder()
            data = context.update(data) + context.finalize()
        worker = cipher.encryptor() if encrypt else cipher.decryptor()
        result = worker.update(data) + worker.finalize()
        if not encrypt and pkcs7:
            context = padding.PKCS7(128).unpadder()
            result = context.update(result) + context.finalize()
        return result
    except exceptions.InvalidTag as exc:
        raise ValueError('Tag inválida. Confira chave, nonce, AAD e criptograma.') from exc
    except exceptions.UnsupportedAlgorithm as exc:
        raise ValueError(f'O suporte a {mode} depende da versão do cryptography e do OpenSSL.') from exc


def aes_example(mode):
    count = 32 if mode in ('XTS', 'SIV') else 16
    key = bytes(range(count)).hex()
    nonce_size = AUTH_MODES[mode][1] if mode in AUTH_MODES else (0 if mode == 'ECB' else 16)
    iv = bytes(range(32, 32 + nonce_size)).hex()
    aad = b'curso-ctf'.hex() if mode in AUTH_MODES else ''
    pkcs7 = mode in ('ECB', 'CBC')
    message = f'CTF{{aes_{mode.lower().replace("-", "_")}_exemplo}}'.encode()
    encrypted = aes_transform(mode, key, message.hex(), iv, aad_hex=aad, pkcs7=pkcs7, encrypt=True)
    data, tag = (encrypted[:-16], encrypted[-16:]) if mode in AUTH_MODES and mode != 'SIV' else (encrypted, b'')
    return key, data.hex(), iv, tag.hex(), aad, pkcs7


if __name__ == '__main__':
    request = json.load(sys.stdin)
    try:
        print(aes_transform(*request['args'], encrypt=request['encrypt']).hex())
    except ValueError as exc:
        sys.exit(str(exc))
