"""Recover a numeric CBC IV for the CyberOps known-plaintext exercise."""
import argparse
import hashlib

from ctf_aes_modes import aes_transform


def recover_message(seed, first_block, ciphertext_hex):
    known = first_block.encode('utf-8')
    if len(known) != 16:
        raise ValueError('O texto inicial precisa ter 16 bytes em UTF-8.')
    ciphertext = bytes.fromhex(ciphertext_hex)
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError('O criptograma precisa conter blocos completos de 16 bytes.')
    key = hashlib.sha1(seed.encode('utf-8')).digest()[:16]

    # CBC: P1 = AES_DEC(K, C1) XOR IV.
    block = aes_transform('ECB', key.hex(), ciphertext[:16].hex())
    iv = bytes(left ^ right for left, right in zip(block, known))
    if not iv.isdigit():
        raise ValueError('O IV recuperado não tem 16 dígitos ASCII. Confira a semente e o texto inicial.')

    message = aes_transform('CBC', key.hex(), ciphertext.hex(), iv.hex(), pkcs7=True)
    return iv.decode('ascii'), message


def recovery_report(seed, first_block, ciphertext_hex):
    iv, message = recover_message(seed, first_block, ciphertext_hex)
    try:
        text = message.decode('utf-8')
    except UnicodeDecodeError:
        return f'Código secreto: {iv}\nMensagem em hexadecimal: {message.hex()}'
    return f'Código secreto: {iv}\nMensagem: {text}'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('semente')
    parser.add_argument('texto_inicial')
    parser.add_argument('criptograma_hex')
    args = parser.parse_args()
    try:
        print(recovery_report(args.semente, args.texto_inicial, args.criptograma_hex))
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
