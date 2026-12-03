"""Human-readable interpretation; no malware verdict is inferred from static hints."""
from collections import Counter
from html import escape
from pathlib import Path

VERSION = '1.1.0'
NOTICE = ('게임, 복돌 등의 폴더를 검사하는 프로그램입니다. 복돌이더라도 당신의 컴퓨터의 보안이 우선입니다. '
          '그러나 복돌, 불법 복제 게임을 옹호하는 것은 아닙니다. '
          '모든 파일을 세세하게 분석한 것이 아니니 전적으로 믿지 마십시오')
SIGNATURES = {
    'Valid': ('유효한 서명', 'Windows가 전자서명을 유효하다고 확인했습니다. 악성 행위가 없다는 보증은 아닙니다.'),
    'NotSigned': ('서명 없음', '서명 없는 게임 DLL도 흔합니다. 이 사실만으로 악성이라고 판단할 수 없습니다.'),
    'HashMismatch': ('서명 해시 불일치', '서명과 파일 내용이 맞지 않습니다. 변조 또는 손상 가능성이 있으므로 출처를 재확인하세요.'),
    'NotTrusted': ('신뢰 확인 실패', 'Windows가 서명 신뢰를 확인하지 못했습니다. 인증서나 신뢰 체계 문제도 가능합니다.'),
    'UnknownError': ('서명 확인 오류', '서명을 확인하지 못했습니다. 안전 판정 근거로 사용할 수 없습니다.'),
    'NotSupportedFileFormat': ('서명 형식 미지원', '이 형식의 서명은 이 방식으로 확인할 수 없습니다.'),
    'Incompatible': ('서명 호환 문제', '이 시스템에서 서명을 검증하지 못했습니다.'),
    'Error': ('서명 조회 실패', '경로/권한/Windows 오류로 서명을 확인하지 못했습니다.'),
    '확인 실패': ('서명 조회 실패', '서명 조회 작업이 실패했습니다.'),
    '미확인': ('서명 미확인', '서명 조회 대상이 아니거나 조회를 마치지 못했습니다.'),
}
BAD_SIGNATURES = {'HashMismatch', 'NotTrusted', 'Incompatible'}
SIGNATURE_ERRORS = {'Error', 'UnknownError', '확인 실패'}
ARCHIVES = {'.zip', '.7z', '.rar', '.iso', '.cab'}


def signature_label(status):
    return SIGNATURES.get(status, (status, '상세 상태를 확인하세요.'))[0]


def interpretation(report):
    rows = report.get('rows', [])
    counts = Counter(r.get('signature') for r in rows)
    code = report.get('defender', {}).get('returncode')
    stopped = report.get('outcome') == 'cancelled'
    if stopped:
        title = '검사 중단 · 안전 여부 판단 불가'
    elif report.get('outcome') == 'failed':
        title = '백신 검사 미완료/실패 · 안전 여부 판단 불가'
    elif code == 0:
        title = 'Defender 미탐지 · 안전 보장 아님'
    elif code == 2:
        title = '위협 발견 또는 검사 오류 · 원문 확인 필수'
    else:
        title = '백신 검사 미완료/실패 · 안전 여부 판단 불가'
    review = sum(r.get('level') == '검토' for r in rows)
    archives = sum(r.get('archive', Path(r['path']).suffix.lower() in ARCHIVES) for r in rows)
    errors = len(report.get('errors', []))
    warnings = len(report.get('warnings', []))
    sig_errors = sum(counts[k] for k in SIGNATURE_ERRORS)
    bad = sum(counts[k] for k in BAD_SIGNATURES)
    actions = []
    if code == 2 and not stopped:
        actions.append('대상 파일 실행을 보류하고 아래 Defender 원문에서 탐지명·파일 경로·오류를 확인하세요. 코드 2만으로 악성을 확정할 수 없습니다.')
    elif code != 0 or stopped:
        actions.append('백신 검사를 완료하지 못했습니다. 권한과 Defender 상태를 확인한 뒤 재검사하세요.')
    else:
        actions.append('이번 Defender 검사에서 미탐지였습니다. 출처가 불분명한 파일의 안전을 보장하지 않습니다.')
    if errors or warnings or sig_errors:
        actions.append('검사 제한/오류 목록을 확인하세요. 접근 불가, 조회 실패, 업데이트 실패를 정상 검사로 간주하지 마세요.')
    if bad:
        actions.append('서명 이상 항목의 출처와 변조/손상 가능성을 확인하세요. 게임 파일 무결성 검사 또는 신뢰할 수 있는 원본으로 비교하세요.')
    if archives:
        actions.append('압축파일/디스크 이미지는 내부 정적 분석에서 제외됩니다. 특히 암호 압축은 해제한 폴더를 재검사하세요.')
    if review:
        actions.append('검토 항목을 선택해 근거를 읽으세요. 스크립트/압축파일이라는 이유만으로 악성은 아닙니다.')
    actions.append('VirusTotal 검색은 SHA-256 조회입니다. 결과 없음은 안전을 뜻하지 않으며 탐지 개수만으로 확정하지 마세요.')
    return {'title': title, 'defender_code': code, 'static_review': review,
            'unsigned': counts['NotSigned'], 'signature_issues': bad,
            'signature_errors': sig_errors, 'archives': archives,
            'errors': errors, 'warnings': warnings, 'actions': actions}


def summary_text(report):
    s = interpretation(report)
    lines = [s['title'], '',
             f"전체 파일 {report.get('file_count', 0):,}개 / 상세 분석 {len(report.get('rows', [])):,}개 / 정적 검토 {s['static_review']:,}개",
             f"서명 없음 {s['unsigned']}개 / 서명 이상 {s['signature_issues']}개 / 서명 조회 오류 {s['signature_errors']}개",
             f"누락·오류 {s['errors']}개 / 추가 경고 {s['warnings']}개 / 압축·이미지 {s['archives']}개", '', '다음 확인 사항']
    lines.extend(f'{i}. {a}' for i, a in enumerate(s['actions'], 1))
    lines.extend(['', '분류 읽는 법', '정보 = 참고 정보입니다. 정상 인증 표시가 아닙니다.',
                  '검토 = 직접 확인할 근거가 있습니다. 악성 확정 표시가 아닙니다.',
                  '서명 없음 = 발행자 확인 근거가 부족합니다. 이것만으로 악성은 아닙니다.',
                  '유효한 서명 = 서명 검증 성공입니다. 안전 보장은 아닙니다.'])
    if report.get('warnings'):
        lines.extend(['', '추가 경고', *report['warnings']])
    if report.get('errors'):
        lines.extend(['', '누락·오류'])
        lines.extend(f"{e['path']}\n  {e['reason']}" for e in report['errors'])
    lines.extend(['', 'Defender 원문 (개별 파일 탐지는 이 원문에서 확인)',
                  report.get('defender', {}).get('output') or '(출력 없음)'])
    if report.get('update'):
        lines.extend(['', '정의 업데이트 원문', report['update'].get('output', '')])
    lines.extend(['', '이용 안내', NOTICE])
    return '\n'.join(lines)


def file_text(row):
    status = row.get('signature', '미확인')
    label, explanation = SIGNATURES.get(status, (status, '상태 확인이 필요합니다.'))
    return '\n'.join([
        f"파일: {row['path']}", f"분류: {row['level']} (악성 판정 아님)",
        f"형식: {row['type']} / 크기: {row['size']:,} bytes",
        f'전자서명: {label} ({status})', explanation,
        f"발행자/조회 오류: {row.get('publisher') or '(없음)'}",
        f"SHA-256: {row['sha256']}", '', '검토 근거/참고 정보',
        *(row.get('notes') or ['추가 정적 단서 없음. 안전을 보증하지 않습니다.']),
        '', 'Defender의 파일별 탐지는 요약/Defender 원문을 확인하세요.'])


def html_report(report):
    # All file names, logs and metadata are untrusted text. Never build raw HTML from them.
    s = interpretation(report)
    body = []
    root = report.get('root', '')
    for r in report.get('rows', []):
        try:
            name = Path(r['path']).name if report.get('target_kind') == 'file' else str(Path(r['path']).relative_to(root))
        except ValueError:
            name = r['path']
        cells = [r['level'], name, signature_label(r['signature']), r['sha256'], '\n'.join(r['notes'])]
        body.append('<tr>' + ''.join('<td>' + escape(str(c)) + '</td>' for c in cells) + '</tr>')
    return '''<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Game Folder Guard 검사 보고서</title><style>
body{font:16px/1.65 system-ui,sans-serif;max-width:1400px;margin:30px auto;padding:0 20px;color:#20252c}
h1{font-size:26px}aside{background:#fff3d6;padding:16px;border-left:4px solid #ab6500}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f5f7;padding:16px}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{border:1px solid #ccd2d8;padding:9px;text-align:left;overflow-wrap:anywhere;white-space:pre-wrap}td:nth-child(4){font:12px monospace;max-width:170px}
</style></head><body><h1>''' + escape(s['title']) + '</h1><aside>' + escape(NOTICE) + \
        '</aside><p>검사 폴더: ' + escape(root) + '<br>검사 일시: ' + escape(report.get('started', '')) + \
        '</p><h2>결과 해석 및 Defender 원문</h2><pre>' + escape(summary_text(report)) + \
        '</pre><h2>파일별 정적 분석 (악성 판정 목록이 아닙니다)</h2><table><thead><tr>' + \
        ''.join('<th>' + t + '</th>' for t in ['분류', '파일', '전자서명', 'SHA-256', '근거']) + \
        '</tr></thead><tbody>' + ''.join(body) + '</tbody></table></body></html>'
