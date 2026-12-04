"""Offline evidence analysis."""
import os
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path

from ctf_importer import import_package
from ctf_tools import (
    ELF_TEXT_WORDS, ENCODING_OPERATIONS, EXAM_FLAG_PREFIXES, FLAG_PATTERN, TEST_FLAG_PATTERN,
    analyze_ctf_text, docker_flag_provenance, dynamic_xor_report, elf_xor_flag,
    encoding_operation, file_report, folder_ctf_candidates, http_file_report,
    log_report, transform,
)

MAX_FILE = 8_000_000
MAX_FILES = 12
STEP_TIMEOUT = 6
LOCAL_BUDGET = 18
CONFIDENCE_THRESHOLD = 12
MAX_OUTPUT = 60_000
PCAP_MAGIC = {bytes.fromhex(value) for value in (
    'd4c3b2a1', 'a1b2c3d4', '4d3cb2a1', 'a1b23c4d', '0a0d0d0a',
)}


def classify(path, head=None):
    path = Path(path)
    if head is None:
        with path.open('rb') as handle:
            head = handle.read(16)
    if head.startswith(b'\x7fELF'):
        return 'elf'
    if head.startswith((b'\x89PNG', b'\xff\xd8\xff', b'GIF8', b'BM', b'%PDF')):
        return 'image'
    if head[:4] in PCAP_MAGIC:
        return 'capture'
    if zipfile.is_zipfile(path):
        return 'archive'
    suffix = path.suffix.lower()
    if suffix in ENCODING_OPERATIONS:
        return 'encoding'
    if suffix in {'.pcap', '.pcapng', '.cap'}:
        return 'capture'
    if suffix == '.http' or head.startswith(b'HTTP/'):
        return 'http'
    if suffix == '.log':
        return 'log'
    if suffix in {'.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz'}:
        return 'archive'
    if suffix in {'.txt', '.md', '.py', '.json', '.csv', '.xml', '.html', '.js', '.yaml', '.yml'}:
        return 'text'
    return 'text' if head and all(32 <= byte < 127 or byte in (9, 10, 13) for byte in head) else 'binary'


def normalize_flag(value):
    return value.strip().strip("`'\".,;:!?")


def score_flag(flag, origin='', line=''):
    body = re.split(r'[{\[]', flag, maxsplit=1)[-1][:-1]
    score = 10
    if TEST_FLAG_PATTERN.fullmatch(flag):
        score -= 9
    if any(word in origin.lower() for word in ('readme', 'enunciado', 'ctf.json', 'instructions')):
        score -= 4
    if re.search(r'(?i)exemplo|example|sample|teste|placeholder', body):
        score -= 4
    if len(body) >= 6:
        score += 2
    if len(body) >= 12:
        score += 1
    if re.search(r'[A-Z0-9_]{4,}', body):
        score += 1
    if re.search(r'(?i)\bflag\b', line):
        score += 2
    if flag.startswith(('HTB{', 'CASCO[')):
        score += 1
    if re.fullmatch(r'[a-z_]{3,8}', body):
        score -= 1
    return score


def extract_flags(text, origin='', bonus=0):
    for line in text.splitlines():
        for match in FLAG_PATTERN.finditer(line):
            flag = match[0]
            yield {'flag': flag, 'origin': origin, 'line': line[:300],
                   'score': score_flag(flag, origin, line) + bonus}


XOR_TABLES = tuple(bytes(value ^ key for value in range(256)) for key in range(256))
NONPRINTABLE = re.compile(rb'[^\x20-\x7e\t\r\n]')


def xor_candidates(data):
    sample = data[:4096]
    if sample:
        for key, table in enumerate(XOR_TABLES[1:], 1):
            if len(NONPRINTABLE.findall(sample.translate(table))) <= len(sample) / 10:
                yield key, data[:MAX_OUTPUT].translate(table).decode('ascii', 'replace')


def verdict(result):
    if not result['flags']:
        return 'nenhuma'
    exam_flags = [item for item in result['flags'] if item['flag'].startswith(EXAM_FLAG_PREFIXES)]
    score = max(item['score'] for item in exam_flags or result['flags'])
    return 'confirmada' if score >= CONFIDENCE_THRESHOLD else 'candidata'


def exam_flag_found(result):
    return any(item['flag'].startswith(EXAM_FLAG_PREFIXES) and item['score'] >= CONFIDENCE_THRESHOLD
               for item in result['flags'])


def check_stop(stop):
    if stop is not None and stop.is_set():
        raise InterruptedError('Análise interrompida.')


def run_tool(args, stop, timeout=STEP_TIMEOUT):
    check_stop(stop)
    executable = shutil.which(args[0])
    if not executable:
        return f'{args[0]} indisponível.'
    deadline = time.monotonic() + timeout
    message = ''
    with tempfile.TemporaryFile() as output:
        try:
            with subprocess.Popen([executable, *args[1:]], stdin=subprocess.DEVNULL,
                                  stdout=output, stderr=subprocess.STDOUT) as process:
                try:
                    while process.poll() is None:
                        check_stop(stop)
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            message = '\nTempo limite desta etapa atingido.'
                            break
                        if output.seek(0, os.SEEK_END) > MAX_OUTPUT:
                            break
                        try:
                            process.wait(timeout=min(0.1, remaining))
                        except subprocess.TimeoutExpired:
                            pass
                finally:
                    if process.poll() is None:
                        process.kill()
            output.seek(0)
            data = output.read(MAX_OUTPUT + 1)
            if len(data) > MAX_OUTPUT:
                message += '\nLimite de saída atingido. O resultado é parcial.'
            return data[:MAX_OUTPUT].decode('utf-8', 'replace') + message
        except InterruptedError:
            raise
        except OSError:
            return f'Falha ao executar {args[0]}.'


def record(result, origin, text, bonus=0):
    if text and text.strip():
        text = text[:MAX_OUTPUT]
        result['texts'].append((origin, text))
        result['flags'].extend(extract_flags(text, origin, bonus))


def analyze_file(path, label, result, stop, note, deadline, output=None, hint=None):
    with path.open('rb') as handle:
        data = handle.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        note(f'{label} excede 8 MB.')
        return
    kind = classify(path, data[:16])
    if kind in {'text', 'binary'} and hint in {'capture', 'log'}:
        kind = hint
    operation = encoding_operation(path) if kind in {'encoding', 'text', 'binary'} else None
    tab = {'capture': 'Capturas', 'log': 'Logs'}.get(kind, 'Codificação' if operation else 'Arquivos')
    note(f'\n{label} → {tab}')
    step_number = 0

    def step(instruction, action, bonus=2):
        nonlocal step_number
        check_stop(stop)
        if exam_flag_found(result) or time.monotonic() >= deadline:
            return
        step_number += 1
        note(f'{step_number}. {instruction}')
        text = action()
        record(result, f'{label} · {instruction}', text, bonus)
        if text and output is not None:
            output(text[:3000])

    def tool(instruction, args):
        step(instruction, lambda: run_tool(args, stop, min(STEP_TIMEOUT, deadline - time.monotonic())))

    if kind != 'capture':
        step('Procure flags PMRJ ou PMERJ no conteúdo local antes de tentar conversões.',
             lambda: '\n'.join(line for line in data.decode('utf-8', 'replace').splitlines()
                               if any(prefix in line for prefix in EXAM_FLAG_PREFIXES))[:MAX_OUTPUT], 3)

    if kind == 'capture':
        base = ['tshark', '-n', '-r', str(path)]
        tool('Capturas → Consultas DNS → Ler com TShark. Observe os nomes consultados.',
             [*base, '-Y', 'dns.flags.response == 0', '-T', 'fields', '-e', 'dns.qry.name'])
        tool('Capturas → leia registros TXT nas respostas DNS.',
             [*base, '-Y', 'dns.flags.response == 1 && dns.txt', '-T', 'fields',
              '-e', 'frame.number', '-e', 'dns.qry.name', '-e', 'dns.txt'])
        tool('Capturas → Conversa TCP → índice 0 → Ler com TShark. Leia o conteúdo da conversa.',
             [*base, '-q', '-z', 'follow,tcp,ascii,0'])
    elif operation:
        step(f'Codificação → {operation} → Converter. Leia o resultado.',
             lambda: transform(data.decode('ascii'), operation), 3)
    elif kind == 'log':
        step('Logs → deixe o filtro vazio → Filtrar e agrupar. Compare registros e horários.',
             lambda: log_report(str(path)))
    elif kind == 'http':
        step('Arquivos → Ler resposta HTTP salva. Compare status, cabeçalhos e corpo.',
             lambda: http_file_report(str(path)))
    elif kind == 'image':
        tool('Arquivos → Metadados ExifTool. Procure campos como Comment e Description.',
             ['exiftool', '-G1', '-a', '-s', str(path)])
    elif kind == 'elf':
        step('Arquivos → leia os caracteres embutidos e confira o formato da flag.',
             lambda: '\n'.join(match[0][::4].decode('ascii') for match in ELF_TEXT_WORDS.finditer(data)))
        tool('Arquivos → inspecione estaticamente a rotina revelar_flag com objdump.',
             ['objdump', '-d', '-Mintel', '--disassemble=revelar_flag', '--', str(path)])
        step('Arquivos → confira se a rotina monta a flag com XOR.',
             lambda: elf_xor_flag(path) or '', 3)
    elif kind == 'text':
        if path.name.casefold() == 'dockerfile':
            step('Arquivos → leia as instruções do Dockerfile.',
                 lambda: '\n'.join(docker_flag_provenance(path, data)))
        if path.suffix.lower() == '.py' and b'dynamic_xor_encrypt' in data and b'gen_priv_key' in data:
            step('Arquivos → Resolver XOR crazyx0r. Confira o texto reconstruído.',
                 lambda: dynamic_xor_report(path), 4)
        if data.strip():
            step('Arquivos → procure texto legível. Confira também pistas em Base64 e hexadecimal.',
                 lambda: analyze_ctf_text(data[:12000].decode('utf-8', 'replace')))
    step('Arquivos → Assinatura, hash e strings. Confira o texto imprimível.',
         lambda: file_report(str(path)))


def run_pipeline(value, stop=None, zip_password=None, *, progress=None, hint=None, first=None,
                 output=None):
    if not str(value).strip():
        raise ValueError('Selecione um arquivo ou uma pasta.')
    source = Path(value).expanduser().resolve(strict=True)
    if not (source.is_file() or source.is_dir()):
        raise ValueError('Selecione um arquivo comum ou uma pasta.')
    kind = 'folder' if source.is_dir() else classify(source)
    if kind in {'text', 'binary'} and hint in {'capture', 'log'}:
        kind = hint
    result = {'source': str(source), 'kind': kind, 'steps': [], 'flags': [], 'texts': [], 'files': []}
    deadline = time.monotonic() + LOCAL_BUDGET
    remaining = MAX_FILES
    archives = 0

    def note(message):
        result['steps'].append(message)
        if progress is not None:
            progress(message)

    def walk(path, label, depth, root):
        nonlocal remaining, archives
        check_stop(stop)
        if not remaining or exam_flag_found(result) or time.monotonic() >= deadline:
            return
        remaining -= 1
        result['files'].append(label)
        if path.stat().st_size > MAX_FILE:
            note(f'{label} excede 8 MB.')
            return
        if zipfile.is_zipfile(path):
            if depth == 0 or archives >= 4:
                note(f'{label}: limite de ZIPs aninhados atingido.')
                return
            archives += 1
            package = import_package(path, root, limit_mib=64, stop=stop, zip_password=zip_password)
            note(f'{label}: ZIP validado, {len(package["files"])} arquivo(s).')
            if path == source and package['url']:
                result['url'] = package['url']
            for name in ('readme', 'description', 'instructions'):
                record(result, f'{label} · ctf.json · {name}', package.get(name))
            for name in package['files'][:remaining]:
                analyze_item(name, f'{label}/{name.relative_to(package["root"]).as_posix()}', depth - 1, root)
            return
        analyze_file(path, label, result, stop, note, deadline, output,
                     hint if path == source or (first and path == Path(first)) else None)

    def analyze_item(path, label, depth, root):
        try:
            walk(path, label, depth, root)
        except InterruptedError:
            raise
        except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
            note(f'{label}: {exc}')

    with tempfile.TemporaryDirectory(prefix='cyberpm-solve-') as directory:
        root = Path(directory)
        if source.is_dir():
            targets = folder_ctf_candidates(source, stop, MAX_FILES)
            if first:
                selected = Path(first).resolve()
                if selected.is_relative_to(source) and selected.is_file():
                    targets = [selected, *(path for path in targets if path != selected)]
            for path in targets:
                if not remaining or exam_flag_found(result) or time.monotonic() >= deadline:
                    break
                analyze_item(path, path.relative_to(source).as_posix(), 2, root)
        else:
            walk(source, source.name, 2, root)
    if not remaining:
        note(f'Limite de {MAX_FILES} itens atingido.')
    if time.monotonic() >= deadline:
        note('Tempo da leitura inicial atingido. Use o roteiro para continuar na ferramenta.')
    check_stop(stop)
    best = {}
    for item in sorted(result['flags'], key=lambda flag: (not flag['flag'].startswith(EXAM_FLAG_PREFIXES), -flag['score'], flag['flag'])):
        best.setdefault(item['flag'], item)
    result['flags'] = list(best.values())
    return result


def format_report(result):
    lines = [f'Evidência: {result["source"]}', f'Tipo: {result["kind"]}', '',
             'Candidatas a flag (formatos PMRJ e PMERJ primeiro)' if result['flags']
             else 'Nenhuma flag reconhecida pelas ferramentas locais.']
    lines.extend(f'  {item["flag"]} · pontos {item["score"]} · {item["origin"]}'
                 for item in result['flags'][:5])
    lines.extend(['', 'Passos executados', *result['steps']])
    for origin, text in result['texts']:
        lines.extend(['', origin, text[:8000]])
        if sum(map(len, lines)) > MAX_OUTPUT:
            break
    return '\n'.join(lines)[:MAX_OUTPUT]
