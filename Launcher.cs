using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;
using Microsoft.Win32;

class Launcher {
    [STAThread]
    static void Main() {
        string dir = AppDomain.CurrentDomain.BaseDirectory;
        string script = Path.Combine(dir, "guard.py");
        if (!File.Exists(script)) {
            MessageBox.Show("ZIP 전체를 압축 해제한 다음 실행하세요. guard.py 파일이 필요합니다.", "Game Folder Guard");
            return;
        }
        string executable = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "pyw.exe");
        string args = "-3 \"" + script + "\"";
        if (!File.Exists(executable)) {
            executable = FindPython();
            args = "\"" + script + "\"";
        }
        if (executable == null || !File.Exists(executable)) {
            MessageBox.Show("Python 3 (tkinter 포함)이 필요합니다. python.org의 Windows Python을 설치하세요.", "Game Folder Guard");
            return;
        }
        try {
            Process.Start(new ProcessStartInfo(executable, args) {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = dir
            });
        } catch (Exception e) { MessageBox.Show(e.Message, "Game Folder Guard"); }
    }
    static string FindPython() {
        foreach (RegistryKey hive in new [] {Registry.CurrentUser, Registry.LocalMachine}) {
            using (RegistryKey root = hive.OpenSubKey(@"Software\Python\PythonCore")) {
                if (root == null) continue;
                string[] versions = root.GetSubKeyNames();
                Array.Reverse(versions);
                foreach (string version in versions) {
                    if (!version.StartsWith("3.")) continue;
                    using (RegistryKey k = root.OpenSubKey(version + @"\InstallPath")) {
                        if (k == null) continue;
                        string path = k.GetValue("WindowedExecutablePath") as string;
                        if (path != null && File.Exists(path)) return path;
                        string folder = k.GetValue("") as string;
                        if (folder != null && File.Exists(Path.Combine(folder, "pythonw.exe"))) return Path.Combine(folder, "pythonw.exe");
                    }
                }
            }
        }
        return null;
    }
}
