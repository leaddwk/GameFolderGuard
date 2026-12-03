# GitHub 업로드·배포

권장 저장소 이름: `GameFolderGuard`

## 소스 올리기

README.md, guard.py, reporting.py, Launcher.cs, build.py, test_guard.py,
test_reporting.py, docs, .github, .gitignore, CHANGELOG.md를 버전 관리합니다.
사용자가 검사한 파일, 개인 보고서, build/dist, EXE, Python 캐시를 커밋하지 않습니다.

저장소를 만든 다음 GitHub의 새 저장소 안내에 맞춰 원격 주소를 연결하고 push하세요.
저장소가 공개되면 코드와 README에 쓴 내용이 누구에게나 보입니다.

## 배포 파일

`build.py`로 만든 `dist/GameFolderGuard-1.1.0.zip`을 릴리스 첨부 파일로 사용합니다.
ZIP은 Python이 설치된 Windows에서 동작하는 실행기와 소스를 포함합니다.
**Python 없이 실행되는 단일 EXE로 소개하지 마세요.**

GitHub Actions가 완료되면 실행 결과의 Artifacts에서도 같은 ZIP을 받을 수 있습니다.
Actions 실행·GitHub Release 공개 여부는 원격 저장소에서 별도로 확인해야 합니다.

프로그램에는 백신 예외 설정/실시간 보호 해제 안내를 넣지 않습니다.
README의 이용 안내와 결과 해석 안내를 함께 유지하세요.
