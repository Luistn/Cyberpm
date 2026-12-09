"""Read-only search for flags and clues in VM files and disk images."""
from collections.abc import Callable
from dataclasses import dataclass, field
import os
from pathlib import Path, PurePosixPath
import re
from shlex import join
import shutil
import subprocess
import tarfile
import tempfile
from threading import Event

from ctf_tools import FLAG_PATTERN, HASH_CANDIDATE

DISK_TOOLS = {'guestfish': 'guestfish', 'stdbuf': 'coreutils'}
DISK_FORMATS = {'.vdi': 'vdi', '.vmdk': 'vmdk', '.qcow2': 'qcow2', '.img': 'raw', '.raw': 'raw'}
FLAG_BYTES = re.compile(FLAG_PATTERN.pattern.encode('ascii'), FLAG_PATTERN.flags & ~re.UNICODE)
FLAG_MARKERS = (b'pmerj{', b'pmrj{', b'ctf{', b'casco{', b'casco[', b'htb{', b'flag{')
PROGRESS_INTERVAL = 64 * 1024 ** 2
MAX_HINTS = 20
MAX_TEXT_LINE = 4096
MAX_GUIDE_LINES = 8
GUIDE_HEADING = re.compile(
    r'\b(?:(?:como|para) (?:achar|encontrar|obter|localizar) (?:a )?flag'
    r'|como (?:resolver (?:a vm|o desafio)|acessar a vm)'
    r'|how to (?:find|get|locate) (?:the )?flag|flag walkthrough'
    r'|(?:passo a passo|instruções|instructions|steps|roteiro)\b.{0,60}\bflag)\b',
    re.IGNORECASE,
)
GUIDE_FILE = re.compile(r'(?:flag|desafio|challenge|ctf|walkthrough|write[-_ ]?up)', re.IGNORECASE)
GUIDE_SECTION = re.compile(r'\b(?:passo a passo|instruções|instructions|steps|roteiro|walkthrough)\b',
                           re.IGNORECASE)


def flag_format(prefixes):
    if not prefixes:
        return FLAG_BYTES, FLAG_MARKERS
    if prefixes == ('*',):
        return re.compile(rb'\b[A-Za-z][A-Za-z0-9_-]{0,31}\{[^{}\s]{1,150}\}'), (b'{',)
    if any(not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}', prefix) for prefix in prefixes):
        raise ValueError('Use prefixos com até 32 letras, números, hífen ou sublinhado, ou somente *.')
    escaped = b'|'.join(re.escape(prefix.encode('ascii')) for prefix in prefixes)
    pattern = re.compile(rb'\b(?:' + escaped + rb')\{[^{}\s]{1,150}\}', re.IGNORECASE)
    return pattern, tuple(prefix.lower().encode('ascii') + b'{' for prefix in prefixes)


@dataclass
class ScanStats:
    files: int = 0
    matches: int = 0
    bytes_read: int = 0
    entries_seen: int = 0
    progress_start_bytes: int = 0
    progress_start_entries: int = 0
    expected_bytes: int | None = None
    expected_entries: int | None = None
    disk_estimate: bool = False
    disks: int = 0
    flag_paths: list[str] = field(default_factory=list)
    flag_path_count: int = 0
    challenge_paths: list[str] = field(default_factory=list)
    challenge_path_count: int = 0
    progress: Callable[[str], None] | None = None
    on_finding: Callable[[str], None] | None = None
    on_hint: Callable[[str], None] | None = None
    kali_commands: bool = False
    hash_hints: list[str] = field(default_factory=list)
    guide_hints: list[str] = field(default_factory=list)
    pattern: re.Pattern[bytes] = FLAG_BYTES
    markers: tuple[bytes, ...] = FLAG_MARKERS

    on_percent: Callable[[float | None], None] | None = None
    resume_gate: Event | None = None
    on_location: Callable[[str], None] | None = None

    def begin_progress(self, entries, size, *, disk=False):
        self.progress_start_bytes = self.bytes_read
        self.progress_start_entries = self.entries_seen
        self.expected_entries = entries
        self.expected_bytes = size
        self.disk_estimate = disk
        self.report_progress()

    def show_location(self, directory, filename=None, *, phase='Analisando', disk=None):
        if not self.on_location:
            return
        location = f'{phase} · Pasta: {str(directory)!r}'
        if filename is not None:
            location += f' · Arquivo: {filename!r}'
        if disk is not None:
            location += f' · Disco: {disk}'
        self.on_location(location)

    def report_progress(self, *, complete=False):
        if not self.progress and not self.on_percent:
            return
        entries = self.entries_seen - self.progress_start_entries
        size = self.bytes_read - self.progress_start_bytes
        if self.expected_entries is None or self.expected_bytes is None:
            return
        entry_percent = 100 if complete else min(99.9, 100 * entries / max(1, self.expected_entries))
        byte_percent = 100 if complete else min(99.9, 100 * size / max(1, self.expected_bytes))
        if self.progress:
            noun = 'entradas do disco' if self.disk_estimate else 'arquivos da pasta'
            estimate = 'estimados' if self.disk_estimate else 'previstos'
            byte_status = (f'{size:,} bytes examinados · varredura concluída'
                           if complete else f'{size:,}/{self.expected_bytes:,} bytes '
                           f'({byte_percent:.1f}% dos {estimate})')
            message = (f'{entries}/{self.expected_entries} {noun} ({entry_percent:.1f}%) · '
                       f'{self.files} arquivos lidos no total · {byte_status}')
            self.progress(message.replace(',', '.'))
        if self.on_percent:
            self.on_percent(byte_percent)

    def record_bytes(self, size):
        previous = self.bytes_read
        self.bytes_read += size
        if previous == self.progress_start_bytes or previous // PROGRESS_INTERVAL != self.bytes_read // PROGRESS_INTERVAL:
            self.report_progress()

    def record_entry(self):
        self.entries_seen += 1
        if (self.entries_seen - self.progress_start_entries) % 128 == 0:
            self.report_progress()

    def record_path(self, name, label):
        filename = Path(name).name.casefold()
        if 'flag' in filename:
            self.flag_path_count += 1
            paths = self.flag_paths
            description = 'Arquivo com “flag” no nome'
        elif any(word in filename for word in ('desafio', 'challenge', 'ctf')):
            self.challenge_path_count += 1
            paths = self.challenge_paths
            description = 'Possível arquivo de desafio'
        else:
            return
        if len(paths) < MAX_HINTS:
            paths.append(label)
            if self.on_finding:
                self.on_finding(f'{description} · {label}')

    def record_hint(self, hints, message):
        if len(hints) < MAX_HINTS and message not in hints:
            hints.append(message)
            if self.on_hint:
                self.on_hint(message)


def scan_text_lines(lines, label, stats, guide, guide_file):
    for raw in lines:
        if len(stats.hash_hints) >= MAX_HINTS and len(stats.guide_hints) >= MAX_HINTS:
            break
        if not raw or len(raw) > MAX_TEXT_LINE:
            continue
        line = raw.decode('utf-8', errors='replace').strip().expandtabs(4)
        if not line.isprintable() or '\ufffd' in line:
            continue
        if len(stats.hash_hints) < MAX_HINTS:
            for match in HASH_CANDIDATE.finditer(line):
                stats.record_hint(stats.hash_hints, f'Possível hash · {label} · {match.group()}')
                if len(stats.hash_hints) >= MAX_HINTS:
                    break
        if guide:
            guide.append(line[:300])
            if len(guide) == MAX_GUIDE_LINES:
                record_guide(label, stats, guide)
        elif len(stats.guide_hints) < MAX_HINTS and (
            GUIDE_HEADING.search(line) or (guide_file and GUIDE_SECTION.search(line))
        ):
            guide.append(line[:300])


def record_guide(label, stats, guide):
    if guide:
        excerpt = '\n'.join(f'  {line}' for line in guide)
        stats.record_hint(stats.guide_hints, f'Possível roteiro encontrado no arquivo · {label}\n{excerpt}')
        guide.clear()


def scan_stream(stream, label, stop, stats, *, path, disk=None):
    seen = set()
    tail = b''
    offset = 0
    text_tail = b''
    guide = []
    guide_file = GUIDE_FILE.search(PurePosixPath(path).name)
    while True:
        check_stop(stop, stats.resume_gate)
        block = stream.read(256 * 1024)
        if not block:
            break
        check_stop(stop, stats.resume_gate)
        stats.record_bytes(len(block))
        if len(stats.hash_hints) < MAX_HINTS or len(stats.guide_hints) < MAX_HINTS:
            lines = block.split(b'\n')
            if text_tail is not None:
                lines[0] = text_tail + lines[0]
            else:
                lines.pop(0)
            if lines:
                text_tail = lines.pop()
                if len(text_tail) > MAX_TEXT_LINE:
                    text_tail = None
            scan_text_lines(lines, label, stats, guide, guide_file)
        data = tail + block
        lowered = data.lower()
        if any(marker in lowered for marker in stats.markers):
            for match in stats.pattern.finditer(data):
                if offset > len(tail) and match.start() == 0:
                    continue
                raw = match.group()
                flag = raw.decode('utf-8', errors='ignore')
                if flag.isprintable() and flag.encode('utf-8') == raw and flag not in seen:
                    check_stop(stop, stats.resume_gate)
                    seen.add(flag)
                    position = offset - len(tail) + match.start()
                    finding = f'{label} · {flag} · byte {position}.'
                    if stats.kali_commands:
                        grep = ['grep', '-aobF', '--', flag]
                        if disk is None:
                            finding += '\nConfira a flag e sua posição em bytes no arquivo:\n'
                            finding += join([*grep, str(path)])
                        else:
                            read = ['guestfish', '--ro', f'--format={DISK_FORMATS[disk.suffix.lower()]}',
                                    '-a', str(disk), '-i', 'download', str(path), '-']
                            finding += '\nLeia o arquivo interno em modo somente leitura e confira a flag:\n'
                            finding += f'LIBGUESTFS_BACKEND=direct {join(read)} | {join(grep)}'
                    else:
                        finding += ' Para conferir, abra esse arquivo e procure literalmente a flag exibida.'
                    yield finding
        tail = data[-1024:]
        offset += len(block)
    if text_tail:
        scan_text_lines((text_tail,), label, stats, guide, guide_file)
    record_guide(label, stats, guide)
    stats.files += 1


def check_stop(stop, resume_gate):
    while True:
        if stop is not None and stop.is_set():
            raise InterruptedError()
        if resume_gate is None or resume_gate.wait(0.1):
            return


def scan_disk(path, label, stop, stats, guest_directory):
    guestfish = shutil.which('guestfish')
    if guestfish is None:
        raise ValueError('Para ler imagens de disco, instale o pacote guestfish.')
    stdbuf = shutil.which('stdbuf')
    if stdbuf is None:
        raise ValueError('Instale coreutils para obter o progresso da leitura do disco.')
    with tempfile.TemporaryDirectory(prefix='cyberpm-vm-') as temporary:
        listing = Path(temporary) / 'entries'
        args = [stdbuf, '-oL', guestfish, '--ro', f'--format={DISK_FORMATS[path.suffix.lower()]}',
                '-a', str(path), '-i', 'find0', guest_directory, str(listing), ':',
                'du', guest_directory, ':', 'tar-out', guest_directory, '-']
        yield from scan_disk_archive(args, listing, label, stop, stats, guest_directory, disk=path)


def scan_disk_archive(args, listing, label, stop, stats, guest_directory, *, disk):
    with tempfile.TemporaryFile() as errors, subprocess.Popen(
        args, stdout=subprocess.PIPE, stderr=errors, stdin=subprocess.DEVNULL,
        env={**os.environ, 'LIBGUESTFS_BACKEND': 'direct'},
    ) as process:
        finished = False
        try:
            check_stop(stop, stats.resume_gate)
            size = process.stdout.readline(128).strip()
            check_stop(stop, stats.resume_gate)
            if not size.isdigit() or not listing.is_file():
                errors.seek(0)
                detail = errors.read(4096).decode(errors='replace').strip()
                raise ValueError(detail or 'O guestfish não entregou o inventário inicial do disco.')
            with listing.open('rb') as index:
                entries = sum(block.count(b'\0') for block in iter(lambda: index.read(256 * 1024), b''))
            stats.begin_progress(entries, int(size) * 1024, disk=True)
            with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
                while True:
                    check_stop(stop, stats.resume_gate)
                    member = archive.next()
                    if member is None:
                        break
                    check_stop(stop, stats.resume_gate)
                    if member.name not in ('.', './'):
                        stats.record_entry()
                    guest_path = PurePosixPath(guest_directory, member.name.lstrip('/'))
                    if member.isdir():
                        stats.show_location(guest_path, disk=label)
                    elif member.isfile():
                        stats.show_location(guest_path.parent, guest_path.name, disk=label)
                        guest_path = str(guest_path)
                        member_label = f'{label} / {guest_path!r}'
                        stats.record_path(member.name, member_label)
                        with archive.extractfile(member) as stream:
                            yield from scan_stream(stream, member_label, stop, stats, path=guest_path, disk=disk)
            while True:
                check_stop(stop, stats.resume_gate)
                if not process.stdout.read(256 * 1024):
                    break
            check_stop(stop, stats.resume_gate)
            finished = True
        except tarfile.TarError as exc:
            errors.seek(0)
            message = errors.read(4096).decode(errors='replace').strip()
            raise ValueError(message or f'Não foi possível ler o sistema de arquivos: {exc}') from exc
        finally:
            process.stdout.close()
            if process.poll() is None and not finished:
                process.kill()
        if process.wait():
            errors.seek(0)
            raise ValueError(errors.read(4096).decode(errors='replace').strip()
                             or 'O guestfish não concluiu a leitura do disco.')
        stats.disks += 1
        stats.report_progress(complete=True)


def record_matches(matches, results, stats):
    for match in matches:
        stats.matches += 1
        if stats.on_finding:
            stats.on_finding(f'Candidata a flag · {match}')
        else:
            results.append(match)


def vm_flag_report(source, stop=None, *, progress=None, prefixes=(), guest_directory='/',
                   on_finding=None, on_percent=None, resume_gate=None, prepare_disk=None,
                   on_location=None, on_hint=None, kali_commands=False):
    root = Path(source).expanduser().resolve(strict=True)
    results = []
    errors = []
    prefixes = tuple(dict.fromkeys(
        prefix for value in prefixes for part in value.split(',') if (prefix := part.strip())
    ))
    pattern, markers = flag_format(prefixes)
    stats = ScanStats(progress=progress, on_finding=on_finding, pattern=pattern, markers=markers,
                      on_percent=on_percent, resume_gate=resume_gate, on_location=on_location,
                      on_hint=on_hint, kali_commands=kali_commands)
    directory = PurePosixPath(guest_directory)
    if not directory.is_absolute() or '..' in directory.parts or '\x00' in guest_directory:
        raise ValueError('Informe um caminho interno absoluto, por exemplo /home ou /var/www.')
    guest_directory = str(directory)
    is_directory = root.is_dir()
    if is_directory:
        if guest_directory != '/':
            raise ValueError('Use o caminho interno ao selecionar um arquivo de disco.')
        if progress:
            progress('Inventariando arquivos e tamanhos da pasta…')
        stats.show_location(root, phase='Inventariando')
        candidates = []
        loose_files = loose_bytes = 0
        for parent, _, files in os.walk(root, onerror=lambda exc: errors.append(str(exc))):
            check_stop(stop, stats.resume_gate)
            stats.show_location(parent, phase='Inventariando')
            for name in sorted(files):
                check_stop(stop, stats.resume_gate)
                stats.show_location(parent, name, phase='Inventariando')
                path = Path(parent) / name
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    if path.suffix.lower() not in DISK_FORMATS:
                        loose_files += 1
                        loose_bytes += path.stat().st_size
                    candidates.append(path)
                except OSError as exc:
                    errors.append(str(exc))
        stats.begin_progress(loose_files, loose_bytes)
    elif root.is_file() and root.suffix.lower() in DISK_FORMATS:
        candidates = (root,)
    else:
        raise ValueError('Selecione uma pasta ou um disco VDI, VMDK, QCOW2, IMG ou RAW.')

    # Keep loose files together so their progress stays comparable to the inventory.
    for path in sorted(candidates, key=lambda item: item.suffix.lower() in DISK_FORMATS):
        check_stop(stop, stats.resume_gate)
        label = repr(str(path.relative_to(root) if is_directory else path.name))
        try:
            if path.is_symlink() or not path.is_file():
                continue
            if path.suffix.lower() in DISK_FORMATS:
                if is_directory and not stats.disk_estimate and stats.expected_entries == loose_files and loose_files:
                    stats.report_progress(complete=not errors)
                stats.expected_entries = stats.expected_bytes = None
                if on_percent:
                    on_percent(None)
                if progress:
                    progress(f'Abrindo e inventariando o disco em modo somente leitura · {label}')
                stats.show_location(path.parent, path.name,
                                    phase=f'Abrindo disco em modo somente leitura · Pasta interna: {guest_directory!r}')
                if prepare_disk is not None:
                    prepare = prepare_disk
                    prepare_disk = None
                    prepare()
                    check_stop(stop, stats.resume_gate)
                matches = scan_disk(path, label, stop, stats, guest_directory)
                record_matches(matches, results, stats)
            else:
                stats.show_location(path.parent, path.name)
                stats.record_path(path.name, label)
                with path.open('rb') as stream:
                    record_matches(scan_stream(stream, label, stop, stats, path=path), results, stats)
                    stats.record_entry()
        except InterruptedError:
            raise
        except (ValueError, OSError) as exc:
            errors.append(f'{label} · {exc}')

    if is_directory and not stats.disk_estimate and stats.expected_entries is not None:
        stats.report_progress(complete=not errors)
    report = [
        'Busca offline por flags e pistas',
        f'Origem: {str(root)!r}',
        f'Diretório interno: {guest_directory!r}' if not is_directory else 'Origem examinada recursivamente.',
        'Formato: ' + ('qualquer prefixo em NOME{…}' if prefixes == ('*',) else
                      ', '.join(f'{prefix}{{…}}' for prefix in prefixes) if prefixes else
                      'PMERJ{…}, PMRJ{…}, CTF{…}, CASCO{…}, CASCO[…], HTB{…}, flag{…}'),
        f'Discos com leitura concluída: {stats.disks} · Arquivos lidos: {stats.files} '
        f'· Dados examinados: {stats.bytes_read / (1024 ** 2):.2f} MiB',
        '',
    ]
    if stats.matches:
        report.extend([f'Candidatas a flag por arquivo: {stats.matches}', *results, '',
                       'Como a flag foi localizada',
                       '1. A origem foi aberta em modo somente leitura.',
                       '2. Os arquivos regulares foram examinados pelo formato indicado no relatório.',
                       '3. O caminho e o byte da primeira ocorrência identificam onde conferir cada candidata.',
                       '4. Abra a evidência original. Se estiver num disco de VM, extraia só esse arquivo '
                       'com guestfish em modo somente leitura. Em seguida, procure o texto exato da flag '
                       'com grep -aobF para conferir a posição em bytes.'])
    elif stats.files:
        report.append('Nenhuma flag literal reconhecida nos arquivos lidos.')
    else:
        report.append('Nenhum arquivo foi lido.')
    if stats.flag_paths:
        report.extend(['', f'Arquivos com “flag” no nome ({stats.flag_path_count}, até {MAX_HINTS} exibidos)'])
        if not on_finding:
            report.extend(stats.flag_paths)
    if stats.challenge_paths:
        report.extend(['', f'Possíveis arquivos de desafio ({stats.challenge_path_count}, até {MAX_HINTS} exibidos)'])
        if not on_finding:
            report.extend(stats.challenge_paths)
    for heading, hints in (('Possíveis hashes', stats.hash_hints),
                           ('Possíveis roteiros', stats.guide_hints)):
        if hints:
            report.extend(['', f'{heading} · {len(hints)} exibidos (limite de {MAX_HINTS})'])
            if not on_hint:
                report.extend(hints)
    if errors:
        report.extend(['', 'Leitura incompleta', *errors])
    return '\n'.join(report)
