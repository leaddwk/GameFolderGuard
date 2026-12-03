"""Game Folder Guard: read-only inventory plus Microsoft Defender custom scan."""
import base64
import hashlib
import json
import locale
import os
from pathlib import Path
import queue
import re
import stat
import subprocess
import tempfile
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText
import webbrowser
from reporting import VERSION, NOTICE, signature_label, interpretation, summary_text, file_text, html_report

APP = 'Game Folder Guard'
CODE = {0: '검사 완료 · 미탐지 (안전 보장 아님)', 2: '위협 발견 또는 검사 오류 · 원문 확인 필수'}
EXEC = {'.exe', '.dll', '.sys', '.scr', '.com', '.cpl', '.ocx', '.msi'}
SCRIPT = {'.ps1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.lnk', '.url', '.reg', '.py', '.pyw', '.sh', '.ahk'}
ARCHIVE = {'.zip', '.7z', '.rar', '.iso', '.cab', '.jar'}
PREVIEW_LIMIT = 256 * 1024
HIDE = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
PS = str(Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32/WindowsPowerShell/v1.0/powershell.exe')


class Stopped(Exception):
    pass


def powershell(script, env=None, timeout=120, stop=None):
    env = dict(os.environ if env is None else env)
    # Do not inherit PowerShell 7 module paths into Windows PowerShell 5.1.
    env['PSModulePath'] = str(Path(PS).parent / 'Modules') + ';' + str(Path(os.environ.get('ProgramFiles', r'C:\Program Files')) / 'WindowsPowerShell/Modules')
    encoded = base64.b64encode(script.encode('utf-16-le')).decode('ascii')
    p = subprocess.Popen([PS, '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=HIDE, env=env)
    started = time.monotonic()
    try:
        while True:
            if stop is not None and stop.is_set():
                raise Stopped()
            if time.monotonic() - started > timeout:
                raise TimeoutError('Windows 조회 시간 초과')
            try:
                stdout, stderr = p.communicate(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                pass
    finally:
        if p.poll() is None:
            p.kill()
            p.communicate()
    out = stdout.decode('utf-8-sig', errors='replace').strip()
    if p.returncode:
        raise RuntimeError(stderr.decode('utf-8', errors='replace') or out or str(p.returncode))
    return json.loads(out) if out else None


def defender_path():
    base = Path(os.environ.get('ProgramData', r'C:\ProgramData')) / 'Microsoft/Windows Defender/Platform'
    versions = []
    try:
        for p in base.iterdir():
            if re.fullmatch(r'\d+(?:\.\d+)+-\d+', p.name) and (p / 'MpCmdRun.exe').is_file():
                versions.append(p)
    except OSError:
        pass
    versions.sort(key=lambda p: tuple(map(int, re.split(r'[.-]', p.name))), reverse=True)
    for p in [*(v / 'MpCmdRun.exe' for v in versions), Path(os.environ.get('ProgramFiles', r'C:\Program Files')) / 'Windows Defender/MpCmdRun.exe']:
        if p.is_file():
            return p
    raise RuntimeError('Microsoft Defender 검사 엔진을 찾을 수 없습니다. Windows 보안을 확인하세요.')


def walk_files(root, errors, stop):
    pending = [root]
    while pending:
        folder = pending.pop()
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    if stop.is_set():
                        raise Stopped()
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if entry.is_symlink() or getattr(info, 'st_file_attributes', 0) & 0x400:
                            errors.append({'path': entry.path, 'reason': '링크/재분석 지점 건너뜀'})
                        elif entry.is_dir(follow_symlinks=False):
                            pending.append(Path(entry.path))
                        elif stat.S_ISREG(info.st_mode):
                            yield Path(entry.path), info
                    except OSError as e:
                        errors.append({'path': entry.path, 'reason': str(e)})
        except OSError as e:
            errors.append({'path': str(folder), 'reason': str(e)})


def analyze(path, initial, stop, emit=None):
    """Hash every regular file. Content hints only examine a bounded, nonexecuted preview."""
    if stop.is_set():
        raise Stopped()
    suffix = path.suffix.lower()
    with path.open('rb') as f:
        head = f.read(PREVIEW_LIMIT)
        mz = head[:2] == b'MZ'
        h = hashlib.sha256()
        h.update(head)
        hashed = len(head)
        last_progress = time.monotonic()
        while chunk := f.read(1024 * 1024):
            if stop.is_set():
                raise Stopped()
            h.update(chunk)
            hashed += len(chunk)
            if emit and time.monotonic() - last_progress >= 0.5:
                emit('status', f'해시 계산 · {path.name} · {hashed / 1048576:,.1f} / {initial.st_size / 1048576:,.1f} MB')
                last_progress = time.monotonic()
    notes = []
    level = '정보'
    kind = 'MZ/PE 후보' if mz else (suffix or '확장자 없음')
    if head.startswith(b'\x7fELF'):
        kind = 'ELF 실행 형식'
    elif head.startswith((b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xce')):
        kind = 'Mach-O 실행 형식'
    if mz and suffix not in EXEC:
        notes.append('MZ 실행 파일 헤더와 확장자 불일치: 직접 확인 필요')
        level = '검토'
    if suffix in SCRIPT:
        notes.append('스크립트/바로가기/설정 파일: 실행 전 내용과 대상을 확인하세요')
        level = '검토'
    # Extension-independent string hints are advisory, including when found in binaries.
    raw = head.decode('utf-8', errors='ignore') + '\n' + head.decode('utf-16-le', errors='ignore')
    for pattern, reason in [
        (r'(?i)(Add-MpPreference|Set-MpPreference|DisableRealtimeMonitoring|ExclusionPath)', 'Defender 설정/제외 관련 문자열'),
        (r'(?i)(EncodedCommand|FromBase64String|DownloadString|Invoke-Expression)', '인코딩/다운로드/동적 실행 관련 문자열'),
        (r'(?i)(CurrentVersion\\Run|schtasks|New-ScheduledTask)', '자동 실행 등록 관련 문자열'),
        (r'(?i)(vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete|bcdedit\s+/set.{0,80}(?:recoveryenabled|bootstatuspolicy))', '복구/백업 제거 또는 복구 설정 변경 관련 문자열'),
        (r'(?i)(WScript\.Shell|Shell\.Application|mshta(?:\.exe)?|ActiveXObject)', '브라우저/스크립트에서 시스템 실행에 쓰일 수 있는 문자열'),
        (r'(?i)(atob\s*\(|eval\s*\(|new\s+Function\s*\()', '인코딩 해제/동적 코드 실행 문자열 (일반 웹 코드에도 흔함)')]:
        if re.search(pattern, raw):
            notes.append(reason + ' (앞 256 KiB의 참고 정보, 악성 확정 아님)')
            level = '검토'
    if suffix in {'.html', '.htm', '.xhtml', '.svg'} or re.search(r'(?i)<(?:!doctype\s+html|html\b|svg\b)', raw[:8192]):
        notes.append('웹 문서/이미지는 스크립트나 외부 리소스를 포함할 수 있습니다. 렌더링/스크립트 실행/외부 접속 없이 검사했습니다.')
        level = '검토'
    if any('\u202a' <= c <= '\u202e' or '\u2066' <= c <= '\u2069' for c in path.name):
        notes.append('이름에 표시 방향 제어 문자가 있습니다. 실제 확장자를 확인하세요.')
        level = '검토'
    archive = suffix in ARCHIVE or head.startswith((b'PK\x03\x04', b'PK\x05\x06', b'7z\xbc\xaf\x27\x1c', b'Rar!'))
    if archive:
        notes.append('압축/디스크 이미지: 내부 정적 분석 생략. 해제한 폴더를 재검사하세요')
        level = '검토'
        # Do not decompress or parse an unbounded archive central directory.
        if head.startswith(b'PK\x03\x04') and len(head) >= 8 and int.from_bytes(head[6:8], 'little') & 1:
            notes.append('ZIP 첫 항목에 암호화 플래그가 있습니다. 다른 항목의 암호화 여부는 확인하지 않았습니다.')
    after = path.stat()
    if (initial.st_size, initial.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        notes.append('검사 중 파일 변경: 재검사 필요')
        level = '검토'
    return {'path': str(path), 'size': initial.st_size, 'mtime_ns': initial.st_mtime_ns,
            'sha256': h.hexdigest(), 'type': kind, 'archive': archive,
            'preview_bytes': len(head), 'hashed_bytes': hashed,
            'signature': '미확인', 'publisher': '', 'level': level, 'notes': notes}


def signatures(rows, stop, emit):
    candidates = [r for r in rows if r['type'] == 'MZ/PE 후보' or Path(r['path']).suffix.lower() in EXEC | {'.ps1'}]
    script = r'''[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $ErrorActionPreference='Stop'
    $paths = Get-Content -LiteralPath $env:GFG_MANIFEST -Raw -Encoding UTF8 | ConvertFrom-Json
    $result = @(foreach ($p in $paths) {
      try { $s=Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        [pscustomobject]@{path=$p;status=[string]$s.Status;publisher=[string]$s.SignerCertificate.Subject}
      } catch { [pscustomobject]@{path=$p;status='Error';publisher=$_.Exception.Message} }
    })
    ConvertTo-Json -InputObject $result -Compress -Depth 4'''
    for start in range(0, len(candidates), 32):
        if stop.is_set():
            raise Stopped()
        batch = candidates[start:start + 32]
        emit('status', f'전자서명 확인 {start + 1}~{start + len(batch)} / {len(candidates)}')
        try:
            with tempfile.TemporaryDirectory(prefix='gfg-') as tmp:
                manifest = Path(tmp) / 'paths.json'
                manifest.write_text(json.dumps([r['path'] for r in batch], ensure_ascii=False), encoding='utf-8')
                env = os.environ.copy()
                env['GFG_MANIFEST'] = str(manifest)
                results = powershell(script, env=env, timeout=180, stop=stop)
            indexed = {r['path']: r for r in results}
            for row in batch:
                result = indexed.get(row['path'], {'status': 'Error', 'publisher': '결과 누락'})
                row['signature'] = result['status']
                row['publisher'] = result['publisher']
                if result['status'] in {'HashMismatch', 'NotTrusted', 'Error', 'UnknownError', 'Incompatible'}:
                    row['level'] = '검토'
                    row['notes'].append('전자서명 이상/확인 실패: 악성 여부는 별도 판단 필요')
        except Stopped:
            raise
        except Exception as e:
            for row in batch:
                row['signature'] = '확인 실패'
                row['notes'].append(str(e))
                row['level'] = '검토'


def run_engine(args, stop, emit, timeout):
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen([str(defender_path()), *args], stdout=log, stderr=subprocess.STDOUT,
                                   creationflags=HIDE)
        started = time.monotonic()
        try:
            while process.poll() is None:
                if stop.wait(0.25):
                    raise Stopped()
                elapsed = time.monotonic() - started
                if elapsed > timeout:
                    raise TimeoutError('검사 시간 한도 초과. 검사가 끝나지 않았습니다.')
                emit('elapsed', int(elapsed))
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        log.seek(0)
        data = log.read()
        text = data.decode('utf-16') if data.startswith((b'\xff\xfe', b'\xfe\xff')) else data.decode(locale.getpreferredencoding(False), errors='replace')
        return {'returncode': process.returncode, 'output': text}


def scan(root, update, stop, emit):
    report = {'app': APP, 'version': VERSION, 'schema_version': 2, 'notice': NOTICE,
              'started': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
              'root': str(root), 'rows': [], 'errors': [], 'file_count': 0,
              'defender': {'status': '미실시'}, 'warnings': [], 'complete': False,
              'outcome': 'pending', 'coverage': {'hash': 'all regular files', 'content_preview_limit_bytes': PREVIEW_LIMIT,
              'executes_target': False, 'unpacks_archives': False, 'safety_certification': False}}
    try:
        if root.is_symlink() or getattr(root.lstat(), 'st_file_attributes', 0) & 0x400:
            raise RuntimeError('링크/재분석 지점인 검사 대상은 지원하지 않습니다. 실제 파일 또는 폴더를 선택하세요.')
        if not (root.is_file() or root.is_dir()):
            raise RuntimeError('일반 파일 또는 폴더를 선택하세요.')
        report['target_kind'] = 'file' if root.is_file() else 'folder'
        emit('status', 'Defender 상태 확인 중')
        try:
            report['defender_state'] = powershell('''[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
            Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated | ConvertTo-Json -Compress''', stop=stop)
        except Stopped:
            raise
        except Exception as e:
            report['warnings'].append('Defender 상태 조회 실패: ' + str(e))
        emit('status', '파일 목록과 SHA-256 확인 중')
        files = [(root, root.stat())] if root.is_file() else walk_files(root, report['errors'], stop)
        for path, info in files:
            report['file_count'] += 1
            if report['file_count'] % 25 == 0:
                emit('status', f"파일 확인 {report['file_count']}개 · {path.name}")
            try:
                row = analyze(path, info, stop, emit)
                if row:
                    report['rows'].append(row)
            except OSError as e:
                report['errors'].append({'path': str(path), 'reason': str(e)})
        signatures(report['rows'], stop, emit)
        if update:
            emit('status', 'Defender 보안 인텔리전스 업데이트 중')
            result = run_engine(['-SignatureUpdate'], stop, emit, 900)
            report['update'] = result
            if result['returncode'] != 0:
                report['warnings'].append('정의 업데이트 실패: 기존 정의로 검사. 업데이트 로그를 확인하세요.')
        emit('status', 'Defender 전체 대상 검사 중 · 대용량 게임은 오래 걸릴 수 있습니다')
        result = run_engine(['-Scan', '-ScanType', '3', '-File', str(root), '-DisableRemediation'], stop, emit, 86400)
        result['status'] = CODE.get(result['returncode'], '검사 실패 · 안전 여부 판단 불가')
        report['defender'] = result
        report['outcome'] = 'finished'
        if result['returncode'] == 0:
            report['complete'] = not report['errors'] and not report['warnings']
        for row in report['rows']:
            try:
                now = Path(row['path']).stat()
                if (row['size'], row['mtime_ns']) != (now.st_size, now.st_mtime_ns):
                    raise OSError('검사 중 파일 변경됨')
            except OSError as e:
                report['errors'].append({'path': row['path'], 'reason': str(e)})
                report['complete'] = False
    except Stopped:
        report['outcome'] = 'cancelled'
        report['defender']['status'] = '중단됨 · 안전 여부 판단 불가'
        report['warnings'].append('검사가 중단되었습니다. Defender 백그라운드 작업은 별도로 남을 수 있습니다.')
    except Exception as e:
        report['outcome'] = 'failed'
        report['errors'].append({'path': str(root), 'reason': str(e)})
        report['defender']['status'] = '실패 · 안전 여부 판단 불가'
    report['ended'] = time.strftime('%Y-%m-%dT%H:%M:%S%z')
    report['interpretation'] = interpretation(report)
    report['complete'] = (report['outcome'] == 'finished' and report['defender'].get('returncode') == 0
                          and not report['errors'] and not report['warnings']
                          and report['interpretation']['signature_errors'] == 0)
    return report


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP + ' ' + VERSION + ' · 파일·폴더 보안 검사')
        self.geometry('1160x850')
        self.minsize(920, 700)
        self.option_add('*Font', ('맑은 고딕', 10))
        self.events = queue.Queue()
        self.stop = threading.Event()
        self.busy = False
        self.report = None
        self.rows = {}
        self.phase = '파일 또는 폴더를 선택하고 검사 시작을 누르세요.'
        self.started_at = None
        top = ttk.Frame(self, padding=16)
        top.pack(fill='x')
        ttk.Label(top, text='파일·폴더 보안 검사', font=('맑은 고딕', 18, 'bold')).pack(anchor='w')
        ttk.Label(top, text='모든 확장자 · HTML · 문서 · EXE · DLL · 확장자 없는 파일 | 대상 파일 실행 없이 검사').pack(anchor='w', pady=(4, 10))
        line = ttk.Frame(top)
        line.pack(fill='x')
        self.folder = tk.StringVar()
        self.target_entry = ttk.Entry(line, textvariable=self.folder)
        self.target_entry.pack(side='left', fill='x', expand=True)
        ttk.Button(line, text='파일 선택', command=self.choose_file).pack(side='left', padx=5)
        ttk.Button(line, text='폴더 선택', command=self.choose).pack(side='left', padx=5)
        self.go = ttk.Button(line, text='검사 시작', command=self.start)
        self.go.pack(side='left')
        self.update_defs = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text='검사 전 Defender 정의 업데이트 (인터넷 사용)', variable=self.update_defs).pack(anchor='w', pady=(8, 0))
        ttk.Label(top, text='모든 파일을 해시하므로 대용량 게임은 오래 걸립니다. 내용 단서는 파일 앞 256 KiB만 참고합니다.', foreground='#555555').pack(anchor='w')
        ttk.Label(top, text='미탐지 ≠ 안전 확정 · 검토 ≠ 악성 확정 · 암호 압축은 해제 후 재검사', foreground='#9b4d00').pack(anchor='w', pady=5)
        buttons = ttk.Frame(top)
        buttons.pack(fill='x')
        for i, (label, command) in enumerate([
            ('중단', self.stop.set), ('보고서 저장 (HTML/JSON)', self.save),
            ('요약 보기', self.summary), ('SHA-256 복사', self.copy_hash),
            ('VirusTotal 해시 검색', self.lookup), ('안내/결과 해석', self.show_help)]):
            ttk.Button(buttons, text=label, command=command).grid(row=i // 3, column=i % 3, padx=(0, 8), pady=3, sticky='ew')
        for i in range(3):
            buttons.columnconfigure(i, weight=1)
        self.review_only = tk.BooleanVar()
        ttk.Checkbutton(top, text='검토 항목만 표시 (체크를 풀면 일반 데이터 포함 모든 파일 표시)', variable=self.review_only, command=self.fill).pack(anchor='w')
        self.status = tk.StringVar(value=self.phase)
        ttk.Label(top, textvariable=self.status, wraplength=1020).pack(anchor='w', pady=(10, 0))
        self.progress = ttk.Progressbar(top, mode='indeterminate')
        self.progress.pack(fill='x', pady=5)
        center = ttk.Frame(self, padding=(16, 0))
        center.pack(fill='both', expand=True)
        self.tree = ttk.Treeview(center, columns=('level', 'path', 'signature', 'size'), show='headings', selectmode='browse')
        for col, title, width in [('level', '분류', 70), ('path', '파일 (상대 경로)', 600), ('signature', '전자서명', 140), ('size', '크기', 100)]:
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, stretch=(col == 'path'))
        scrollbar = ttk.Scrollbar(center, orient='vertical', command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        self.tree.pack(fill='both', expand=True)
        self.tree.bind('<<TreeviewSelect>>', self.detail)
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill='both', expand=True, padx=16, pady=12)
        self.summary_view = ScrolledText(self.notebook, height=10, wrap='word', state='disabled')
        self.details = ScrolledText(self.notebook, height=10, wrap='word', state='disabled')
        self.log_view = ScrolledText(self.notebook, height=10, wrap='word', state='disabled')
        self.notebook.add(self.summary_view, text=' 요약·다음 조치 ')
        self.notebook.add(self.details, text=' 선택 파일의 근거 ')
        self.notebook.add(self.log_view, text=' Defender 원문 ')
        self.write_text(self.summary_view, NOTICE + '\n\n파일 또는 폴더를 선택하세요. 파일 형식/언어로 검사 대상을 제한하지 않습니다.\n정적 단서만으로 랜섬웨어를 확정하거나 배제할 수 없습니다.')
        self.protocol('WM_DELETE_WINDOW', self.close)
        self.after(100, self.poll)

    def choose(self):
        if not self.busy:
            path = filedialog.askdirectory()
            if path:
                self.folder.set(path)

    def choose_file(self):
        if not self.busy:
            path = filedialog.askopenfilename(filetypes=[('모든 파일', '*')])
            if path:
                self.folder.set(path)

    def emit(self, kind, data):
        self.events.put((kind, data))

    def start(self):
        root = Path(self.folder.get().strip())
        if not self.folder.get().strip() or not (root.is_dir() or root.is_file()):
            messagebox.showerror(APP, '실제 검사할 파일 또는 폴더를 선택하세요.')
            return
        if self.busy:
            return
        self.busy = True
        self.report = None
        self.rows.clear()
        self.tree.delete(*self.tree.get_children())
        for view in (self.summary_view, self.details, self.log_view):
            self.write_text(view, '검사 중입니다. 대상 파일을 실행하지 마세요. 결과는 완료/중단 후 표시됩니다.')
        self.notebook.select(self.summary_view)
        self.stop.clear()
        self.started_at = time.monotonic()
        self.phase = '검사 준비 중'
        self.go.configure(state='disabled')
        self.target_entry.configure(state='disabled')
        self.progress.start()
        update = self.update_defs.get()
        def worker():
            self.emit('done', scan(root.absolute(), update, self.stop, self.emit))
        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        # Collapse status bursts so large folders cannot monopolize the UI thread.
        latest = None
        for _ in range(1500):
            try:
                kind, data = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == 'status':
                self.phase = data
            elif kind == 'elapsed':
                pass
            elif kind == 'done':
                self.report = data
                self.busy = False
                self.progress.stop()
                self.go.configure(state='normal')
                self.target_entry.configure(state='normal')
                self.fill()
                latest = f"{interpretation(data)['title']} | 전체 {data['file_count']}개 · 검토 {interpretation(data)['static_review']}개 · 누락/오류 {len(data['errors'])}개"
                if data['errors'] or data['warnings']:
                    latest += ' · 검사 제한 있음'
                self.summary()
                self.write_text(self.log_view, f"종료 코드: {data['defender'].get('returncode', '(없음)')}\n\n" + data['defender'].get('output', '(원문 없음)'))
        if self.busy and self.started_at is not None:
            latest = f'{self.phase} | 총 경과 {int(time.monotonic() - self.started_at)}초'
        if latest:
            self.status.set(latest)
        self.after(100, self.poll)

    def fill(self):
        self.tree.delete(*self.tree.get_children())
        self.rows.clear()
        if not self.report:
            return
        for i, row in enumerate(self.report['rows']):
            if self.review_only.get() and row['level'] != '검토':
                continue
            key = str(i)
            self.rows[key] = row
            name = Path(row['path']).name if self.report.get('target_kind') == 'file' else os.path.relpath(row['path'], self.report['root'])
            self.tree.insert('', 'end', iid=key, values=(row['level'], name, signature_label(row['signature']), f"{row['size'] / 1024:,.1f} KB"))

    def selected(self):
        items = self.tree.selection()
        return self.rows.get(items[0]) if items else None

    @staticmethod
    def write_text(view, text):
        view.configure(state='normal')
        view.delete('1.0', 'end')
        view.insert('1.0', text)
        view.configure(state='disabled')

    def detail(self, event=None):
        row = self.selected()
        if row:
            self.write_text(self.details, file_text(row))
            self.notebook.select(self.details)

    def copy_hash(self):
        row = self.selected()
        if row:
            self.clipboard_clear()
            self.clipboard_append(row['sha256'])

    def lookup(self):
        row = self.selected()
        if row and messagebox.askyesno(APP, '브라우저에서 이 파일의 SHA-256을 VirusTotal에 조회할까요?\n파일은 업로드하지 않으며 해시가 VirusTotal에 전달됩니다.\n등록된 결과가 없으면 판정할 수 없습니다.'):
            webbrowser.open('https://www.virustotal.com/gui/file/' + row['sha256'])

    def save(self):
        if not self.report:
            messagebox.showinfo(APP, '검사가 완료되거나 중단된 뒤 저장할 수 있습니다.')
            return
        dest = filedialog.asksaveasfilename(defaultextension='.html', initialfile='GameFolderGuard-report.html', filetypes=[('읽기 쉬운 HTML 보고서', '*.html'), ('원본 JSON', '*.json')])
        if dest:
            try:
                if any(Path(dest).resolve() == Path(r['path']).resolve() for r in self.report['rows']):
                    messagebox.showerror(APP, '검사 대상 파일을 보고서로 덮어쓸 수 없습니다. 다른 파일명을 선택하세요.')
                    return
                output = json.dumps(self.report, ensure_ascii=False, indent=2) if Path(dest).suffix.lower() == '.json' else html_report(self.report)
                Path(dest).write_text(output, encoding='utf-8')
            except OSError as e:
                messagebox.showerror(APP, str(e))

    def summary(self):
        if self.report:
            self.write_text(self.summary_view, summary_text(self.report))
            self.notebook.select(self.summary_view)

    def show_help(self):
        window = tk.Toplevel(self)
        window.title('이용 안내 · 결과 해석')
        window.geometry('820x650')
        text = ScrolledText(window, wrap='word', padx=15, pady=15)
        text.pack(fill='both', expand=True)
        text.insert('1.0', NOTICE + '\n\n' + summary_text({'rows': [], 'defender': {}}) + '\n\n검사 범위\n모든 일반 파일의 전체 SHA-256을 계산합니다. 내용 단서는 앞 256 KiB만 참고합니다.\nDefender는 파일 또는 폴더 전체를 지원 범위 안에서 검사합니다. 모든 형식을 완전하게 분석한다는 뜻은 아닙니다.\nHTML도 렌더링하지 않으며 스크립트·매크로·다운로드를 실행하지 않습니다.\n압축 내부 정적 분석과 동적 행위 분석은 하지 않습니다. 랜섬웨어를 확정/배제하지 못합니다.\n보고서에는 로컬 경로가 있으므로 공유 전 확인하세요.')
        text.configure(state='disabled')

    def close(self):
        if self.busy:
            messagebox.showinfo(APP, '먼저 중단을 누르고 결과가 표시될 때까지 기다려 주세요.')
            return
        self.destroy()


if __name__ == '__main__':
    App().mainloop()
