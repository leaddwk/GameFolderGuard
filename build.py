"""Build the small Windows Python launcher and its ZIP; no downloads or policy changes."""
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile


def main():
    root = Path(__file__).resolve().parent
    if os.name != 'nt':
        raise SystemExit('Build requires Windows. Python is also required on the recipient PC.')
    windows = Path(os.environ.get('WINDIR', r'C:\Windows'))
    choices = [windows / 'Microsoft.NET' / name / 'v4.0.30319/csc.exe' for name in ['Framework64', 'Framework']]
    compiler = next((p for p in choices if p.is_file()), None)
    if compiler is None:
        raise SystemExit('Windows C# compiler not found.')
    output = root / 'dist'
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='gfg-build-') as folder:
        exe = Path(folder) / 'GameFolderGuard.exe'
        subprocess.run([str(compiler), '/nologo', '/target:winexe', '/out:' + str(exe),
                        '/reference:System.Windows.Forms.dll', str(root / 'Launcher.cs')], check=True)
        archive = output / 'GameFolderGuard-1.1.0.zip'
        with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as z:
            z.write(exe, 'GameFolderGuard/GameFolderGuard.exe')
            for name in ['guard.py', 'reporting.py', 'Launcher.cs', 'README.md', 'CHANGELOG.md']:
                z.write(root / name, 'GameFolderGuard/' + name)
            for doc in (root / 'docs').glob('*.md'):
                z.write(doc, 'GameFolderGuard/docs/' + doc.name)
        print('Built: ' + str(archive))


if __name__ == '__main__':
    main()
