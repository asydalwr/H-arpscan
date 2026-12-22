using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("H-arpscan Setup")]
[assembly: AssemblyDescription("H-arpscan Installer")]
[assembly: AssemblyProduct("H-arpscan")]
[assembly: AssemblyCompany("asydalwr (https://github.com/asydalwr)")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace HArpscan.Setup
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm());
        }
    }

    internal sealed class SetupForm : Form
    {
        private bool _isArabic = true;
        private bool _completed;

        private readonly PictureBox _logoBox;
        private readonly Label _titleLbl;
        private readonly Label _subLbl;
        private readonly Button _langBtn;
        private readonly Label _pathLbl;
        private readonly TextBox _pathBox;
        private readonly Button _browseBtn;
        private readonly CheckBox _desktopChk;
        private readonly CheckBox _startMenuChk;
        private readonly CheckBox _launchChk;
        private readonly Label _npcapLbl;
        private readonly Button _npcapBtn;
        private readonly Label _dotnetLbl;
        private readonly Button _dotnetBtn;
        private readonly ProgressBar _progress;
        private readonly Label _statusLbl;
        private readonly Label _devLbl;
        private readonly Button _installBtn;
        private readonly Button _cancelBtn;

        public SetupForm()
        {
            Text = "H-arpscan Setup";
            Size = new Size(600, 520);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(11, 17, 32);
            ForeColor = Color.FromArgb(241, 245, 249);
            Font = new Font("Segoe UI", 9.5f);

            Icon embeddedIcon = LoadEmbeddedIcon();
            if (embeddedIcon != null)
            {
                Icon = embeddedIcon;
            }

            var header = new Panel
            {
                Location = new Point(16, 14),
                Size = new Size(552, 74),
                BackColor = Color.FromArgb(22, 32, 51)
            };

            _logoBox = new PictureBox
            {
                Location = new Point(14, 13),
                Size = new Size(48, 48),
                SizeMode = PictureBoxSizeMode.Zoom,
                Image = embeddedIcon != null ? embeddedIcon.ToBitmap() : null
            };
            _titleLbl = new Label
            {
                Location = new Point(74, 12),
                Size = new Size(340, 28),
                Font = new Font("Segoe UI", 14f, FontStyle.Bold),
                ForeColor = Color.FromArgb(56, 189, 248)
            };
            _subLbl = new Label
            {
                Location = new Point(74, 42),
                Size = new Size(340, 20),
                Font = new Font("Segoe UI", 8.5f),
                ForeColor = Color.FromArgb(148, 163, 184),
                Text = "v1.0.0 • by asydalwr (github.com/asydalwr)"
            };
            _langBtn = new Button
            {
                Location = new Point(432, 20),
                Size = new Size(106, 32),
                Text = "English / العربية",
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(241, 245, 249),
                Cursor = Cursors.Hand
            };
            _langBtn.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
            _langBtn.Click += (s, e) => { _isArabic = !_isArabic; ApplyLanguage(); };
            header.Controls.AddRange(new Control[] { _logoBox, _titleLbl, _subLbl, _langBtn });

            var body = new Panel
            {
                Location = new Point(16, 98),
                Size = new Size(552, 316),
                BackColor = Color.FromArgb(22, 32, 51)
            };

            _pathLbl = new Label { Location = new Point(16, 14), Size = new Size(520, 20), ForeColor = Color.FromArgb(148, 163, 184) };
            _pathBox = new TextBox
            {
                Location = new Point(16, 38),
                Size = new Size(472, 26),
                BackColor = Color.FromArgb(15, 23, 42),
                ForeColor = Color.FromArgb(241, 245, 249),
                BorderStyle = BorderStyle.FixedSingle,
                Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "H-arpscan")
            };
            _browseBtn = new Button
            {
                Location = new Point(494, 37),
                Size = new Size(42, 26),
                Text = "...",
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(241, 245, 249)
            };
            _browseBtn.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
            _browseBtn.Click += Browse_Click;

            _desktopChk = new CheckBox { Location = new Point(16, 76), Size = new Size(520, 22), Checked = true, ForeColor = ForeColor };
            _startMenuChk = new CheckBox { Location = new Point(16, 102), Size = new Size(520, 22), Checked = true, ForeColor = ForeColor };
            _launchChk = new CheckBox { Location = new Point(16, 128), Size = new Size(520, 22), Checked = true, ForeColor = ForeColor };

            _npcapLbl = new Label { Location = new Point(16, 160), Size = new Size(406, 30), Font = new Font("Segoe UI", 8.5f) };
            _npcapBtn = new Button
            {
                Location = new Point(428, 158),
                Size = new Size(108, 28),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(56, 189, 248),
                Visible = false
            };
            _npcapBtn.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
            _npcapBtn.Click += (s, e) => OpenUrl("https://npcap.com/#download");

            _dotnetLbl = new Label { Location = new Point(16, 194), Size = new Size(406, 30), Font = new Font("Segoe UI", 8.5f) };
            _dotnetBtn = new Button
            {
                Location = new Point(428, 192),
                Size = new Size(108, 28),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(56, 189, 248),
                Visible = false
            };
            _dotnetBtn.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
            _dotnetBtn.Click += (s, e) => OpenUrl("https://dotnet.microsoft.com/en-us/download/dotnet/10.0");

            _progress = new ProgressBar { Location = new Point(16, 232), Size = new Size(520, 14), Minimum = 0, Maximum = 100 };
            _statusLbl = new Label { Location = new Point(16, 252), Size = new Size(520, 24), ForeColor = Color.FromArgb(148, 163, 184), Font = new Font("Segoe UI", 8.5f) };
            _devLbl = new Label
            {
                Location = new Point(16, 282),
                Size = new Size(520, 24),
                ForeColor = Color.FromArgb(100, 116, 139),
                Font = new Font("Segoe UI", 8f),
                Text = "Developer: asydalwr | GitHub: github.com/asydalwr | Tel: +967776797221 | TG: @riv_m4 | IG/FB: riv.m4"
            };

            body.Controls.AddRange(new Control[]
            {
                _pathLbl, _pathBox, _browseBtn,
                _desktopChk, _startMenuChk, _launchChk,
                _npcapLbl, _npcapBtn, _dotnetLbl, _dotnetBtn,
                _progress, _statusLbl, _devLbl
            });

            _cancelBtn = new Button
            {
                Location = new Point(342, 428),
                Size = new Size(104, 34),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = ForeColor,
                Cursor = Cursors.Hand
            };
            _cancelBtn.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
            _cancelBtn.Click += (s, e) => Close();

            _installBtn = new Button
            {
                Location = new Point(454, 428),
                Size = new Size(114, 34),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(56, 189, 248),
                ForeColor = Color.FromArgb(8, 16, 30),
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            _installBtn.FlatAppearance.BorderSize = 0;
            _installBtn.Click += Install_Click;

            Controls.AddRange(new Control[] { header, body, _cancelBtn, _installBtn });
            ApplyLanguage();
            CheckPrerequisites();
        }

        private void ApplyLanguage()
        {
            RightToLeft = _isArabic ? RightToLeft.Yes : RightToLeft.No;
            RightToLeftLayout = false;
            Text = _isArabic ? "تثبيت H-arpscan" : "H-arpscan Setup";
            _titleLbl.Text = _isArabic ? "تثبيت برنامج H-arpscan" : "Install H-arpscan";
            _pathLbl.Text = _isArabic ? "مجلد التثبيت:" : "Installation Folder:";
            _desktopChk.Text = _isArabic ? "إنشاء اختصار على سطح المكتب" : "Create Desktop shortcut";
            _startMenuChk.Text = _isArabic ? "إنشاء اختصار في قائمة ابدأ" : "Create Start Menu shortcut";
            _launchChk.Text = _isArabic ? "تشغيل H-arpscan بعد انتهاء التثبيت" : "Launch H-arpscan after installation";
            _npcapBtn.Text = _isArabic ? "تنزيل Npcap" : "Get Npcap";
            _dotnetBtn.Text = _isArabic ? "تنزيل .NET 10" : "Get .NET 10";
            _cancelBtn.Text = _isArabic ? (_completed ? "إنهاء" : "إلغاء") : (_completed ? "Finish" : "Cancel");
            _installBtn.Text = _isArabic ? "تثبيت الآن" : "Install Now";
            CheckPrerequisites();
        }

        private void CheckPrerequisites()
        {
            string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            bool npcapOk = File.Exists(Path.Combine(sys, "Npcap", "wpcap.dll")) || File.Exists(Path.Combine(sys, "wpcap.dll"));
            if (npcapOk)
            {
                _npcapLbl.Text = _isArabic ? "✓ تعريف Npcap مثبت وجاهز." : "✓ Npcap packet driver detected.";
                _npcapLbl.ForeColor = Color.FromArgb(16, 185, 129);
                _npcapBtn.Visible = false;
            }
            else
            {
                _npcapLbl.Text = _isArabic ? "تنبيه: Npcap غير مثبت (مطلوب للتشغيل، لا يُضمَّن هنا)." : "Notice: Npcap not found (required at runtime).";
                _npcapLbl.ForeColor = Color.FromArgb(245, 158, 11);
                _npcapBtn.Visible = true;
            }

            string desktopRuntimeDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "shared", "Microsoft.WindowsDesktop.App");
            bool dotnet10Ok = Directory.Exists(desktopRuntimeDir) && Directory.GetDirectories(desktopRuntimeDir, "10.*").Length > 0;
            if (dotnet10Ok)
            {
                _dotnetLbl.Text = _isArabic ? "✓ بيئة .NET 10 Desktop Runtime متوفرة." : "✓ .NET 10 Desktop Runtime detected.";
                _dotnetLbl.ForeColor = Color.FromArgb(16, 185, 129);
                _dotnetBtn.Visible = false;
            }
            else
            {
                _dotnetLbl.Text = _isArabic ? "تنبيه: يتطلب البرنامج .NET 10 Desktop Runtime." : "Notice: .NET 10 Desktop Runtime is required.";
                _dotnetLbl.ForeColor = Color.FromArgb(245, 158, 11);
                _dotnetBtn.Visible = true;
            }
        }

        private void Browse_Click(object sender, EventArgs e)
        {
            using (var dlg = new FolderBrowserDialog())
            {
                dlg.Description = _isArabic ? "اختر مجلد التثبيت" : "Select Installation Folder";
                if (dlg.ShowDialog() == DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
                {
                    _pathBox.Text = Path.Combine(dlg.SelectedPath, "H-arpscan");
                }
            }
        }

        private async void Install_Click(object sender, EventArgs e)
        {
            string targetDir = _pathBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(targetDir))
                return;

            _installBtn.Enabled = false;
            _cancelBtn.Enabled = false;
            _progress.Value = 25;
            _statusLbl.Text = _isArabic ? "جاري فك الحزم وإنشاء الاختصارات..." : "Extracting files and creating shortcuts...";

            bool desktop = _desktopChk.Checked;
            bool startMenu = _startMenuChk.Checked;
            bool launch = _launchChk.Checked;

            try
            {
                await Task.Run(() => PerformInstall(targetDir, desktop, startMenu));
                _progress.Value = 100;
                _completed = true;
                _statusLbl.Text = _isArabic ? "تم التثبيت بنجاح في: " + targetDir : "Installed successfully to: " + targetDir;
                _cancelBtn.Text = _isArabic ? "إنهاء" : "Finish";
                _cancelBtn.Enabled = true;

                if (launch)
                {
                    string exe = Path.Combine(targetDir, "H-arpscan.exe");
                    if (File.Exists(exe))
                    {
                        Process.Start(new ProcessStartInfo { FileName = exe, WorkingDirectory = targetDir, UseShellExecute = true });
                    }
                }
            }
            catch (Exception ex)
            {
                _statusLbl.Text = ex.Message;
                _installBtn.Enabled = true;
                _cancelBtn.Enabled = true;
            }
        }

        private static void PerformInstall(string targetDir, bool createDesktop, bool createStartMenu)
        {
            string fullTargetRoot = ValidateSafeInstallDirectory(targetDir);
            Directory.CreateDirectory(fullTargetRoot);
            string fullTargetPrefix = fullTargetRoot.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var installedFiles = new System.Collections.Generic.List<string>();

            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream stream = asm.GetManifestResourceStream("payload.zip"))
            {
                if (stream == null) throw new InvalidOperationException("Embedded payload.zip not found.");
                using (var archive = new ZipArchive(stream, ZipArchiveMode.Read))
                {
                    foreach (ZipArchiveEntry entry in archive.Entries)
                    {
                        if (string.IsNullOrEmpty(entry.Name))
                            continue;

                        string destPath = Path.GetFullPath(Path.Combine(fullTargetRoot, entry.FullName));
                        if (!destPath.StartsWith(fullTargetPrefix, StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException("Invalid zip entry path.");

                        Directory.CreateDirectory(Path.GetDirectoryName(destPath));
                        entry.ExtractToFile(destPath, overwrite: true);
                        installedFiles.Add(destPath);
                    }
                }
            }

            string exePath = Path.Combine(fullTargetRoot, "H-arpscan.exe");
            string desktopLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "H-arpscan.lnk");
            string startDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "H-arpscan");
            string startLnk = Path.Combine(startDir, "H-arpscan.lnk");

            if (createDesktop)
                CreateShortcut(desktopLnk, exePath, fullTargetRoot);

            if (createStartMenu)
            {
                Directory.CreateDirectory(startDir);
                CreateShortcut(startLnk, exePath, fullTargetRoot);
            }

            string manifestPath = Path.Combine(fullTargetRoot, "install-manifest.txt");
            installedFiles.Add(manifestPath);
            string uninstallScript = Path.Combine(fullTargetRoot, "uninstall.ps1");
            installedFiles.Add(uninstallScript);
            File.WriteAllLines(manifestPath, installedFiles.ToArray(), System.Text.Encoding.UTF8);

            string psTarget = EscapePowerShellSingleQuoted(fullTargetRoot);
            string psDesktop = EscapePowerShellSingleQuoted(desktopLnk);
            string psStartDir = EscapePowerShellSingleQuoted(startDir);
            string psManifest = EscapePowerShellSingleQuoted(manifestPath);
            string delayedDeleteScript =
                "Start-Sleep -Seconds 1; " +
                "if (Test-Path -LiteralPath '" + psManifest + "') { " +
                "Get-Content -LiteralPath '" + psManifest + "' | ForEach-Object { " +
                "if ($_ -and (Test-Path -LiteralPath $_)) { Remove-Item -LiteralPath $_ -Force -ErrorAction SilentlyContinue } } }; " +
                "if (Test-Path -LiteralPath '" + psTarget + "') { " +
                "$remaining = Get-ChildItem -LiteralPath '" + psTarget + "' -Force -ErrorAction SilentlyContinue; " +
                "if (-not $remaining) { Remove-Item -LiteralPath '" + psTarget + "' -Force -ErrorAction SilentlyContinue } }";
            string encodedDelete = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(delayedDeleteScript));

            File.WriteAllText(uninstallScript,
                "$ErrorActionPreference = 'SilentlyContinue'\r\n" +
                "Remove-Item -LiteralPath '" + psDesktop + "' -Force\r\n" +
                "Remove-Item -LiteralPath '" + psStartDir + "' -Recurse -Force\r\n" +
                "Remove-Item -LiteralPath 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\H-arpscan' -Recurse -Force\r\n" +
                "Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand','" + encodedDelete + "')\r\n",
                System.Text.Encoding.UTF8);

            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\H-arpscan"))
            {
                if (key != null)
                {
                    key.SetValue("DisplayName", "H-arpscan");
                    key.SetValue("DisplayVersion", "1.0.0");
                    key.SetValue("Publisher", "asydalwr");
                    key.SetValue("URLInfoAbout", "https://github.com/asydalwr");
                    key.SetValue("InstallLocation", fullTargetRoot);
                    key.SetValue("DisplayIcon", exePath + ",0");
                    key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                    key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                    key.SetValue("UninstallString", "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"" + uninstallScript + "\"");
                }
            }
        }

        private static string EscapePowerShellSingleQuoted(string value)
        {
            return (value ?? string.Empty).Replace("'", "''");
        }

        private static string ValidateSafeInstallDirectory(string targetDir)
        {
            if (string.IsNullOrWhiteSpace(targetDir))
                throw new InvalidOperationException("Installation folder cannot be empty.");

            string full = Path.GetFullPath(targetDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string root = Path.GetPathRoot(full);
            if (string.IsNullOrEmpty(root) || string.Equals(full + Path.DirectorySeparatorChar, root, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Cannot install directly into a drive root directory.");

            Environment.SpecialFolder[] protectedFolders = new[]
            {
                Environment.SpecialFolder.UserProfile,
                Environment.SpecialFolder.Desktop,
                Environment.SpecialFolder.DesktopDirectory,
                Environment.SpecialFolder.MyDocuments,
                Environment.SpecialFolder.ProgramFiles,
                Environment.SpecialFolder.ProgramFilesX86,
                Environment.SpecialFolder.Windows,
                Environment.SpecialFolder.System,
                Environment.SpecialFolder.LocalApplicationData,
                Environment.SpecialFolder.ApplicationData,
                Environment.SpecialFolder.Programs
            };

            foreach (Environment.SpecialFolder sf in protectedFolders)
            {
                string protectedPath = Environment.GetFolderPath(sf);
                if (!string.IsNullOrWhiteSpace(protectedPath))
                {
                    string norm = Path.GetFullPath(protectedPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                    if (string.Equals(full, norm, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("Choose a dedicated subfolder such as '" + Path.Combine(norm, "H-arpscan") + "'.");
                }
            }

            return full;
        }

        private static void CreateShortcut(string shortcutPath, string targetExe, string workingDir)
        {
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return;
            dynamic shell = Activator.CreateInstance(shellType);
            if (shell == null) return;
            dynamic shortcut = shell.CreateShortcut(shortcutPath);
            shortcut.TargetPath = targetExe;
            shortcut.WorkingDirectory = workingDir;
            shortcut.IconLocation = targetExe + ",0";
            shortcut.Description = "H-arpscan - Layer-2 ARP Scanner by asydalwr";
            shortcut.Save();
        }

        private static Icon LoadEmbeddedIcon()
        {
            try
            {
                using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("h-arpscan.ico"))
                {
                    if (s != null) return new Icon(s);
                }
            }
            catch { }
            return null;
        }

        private static void OpenUrl(string url)
        {
            try { Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true }); } catch { }
        }
    }
}
