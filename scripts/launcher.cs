using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("gemini-win-mcp")]
[assembly: AssemblyDescription("gemini-win-mcp 系统托盘启动器")]
[assembly: AssemblyProduct("gemini-win-mcp")]
[assembly: AssemblyVersion("0.3.0.0")]
[assembly: AssemblyFileVersion("0.3.0.0")]

internal static class Program
{
    [STAThread]
    private static int Main()
    {
        string root = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\', '/');
        string pythonw = Path.Combine(root, ".venv", "Scripts", "pythonw.exe");
        string trayScript = Path.Combine(root, "tray.py");

        if (!File.Exists(trayScript))
        {
            MessageBox.Show(
                "未找到托盘入口文件：\n" + trayScript + "\n\n请确保 GeminiWinMcp.exe 位于 gemini-win-mcp 项目根目录。",
                "gemini-win-mcp",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error
            );
            return 1;
        }

        if (!File.Exists(pythonw))
        {
            MessageBox.Show(
                "未找到虚拟环境：\n" + pythonw + "\n\n请先在项目目录执行：\nuv sync --extra dev --extra tray",
                "gemini-win-mcp",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning
            );
            return 1;
        }

        try
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = pythonw;
            psi.Arguments = "-X utf8 \"" + trayScript + "\"";
            psi.WorkingDirectory = root;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            Process.Start(psi);
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                "启动托盘失败：\n" + ex.Message,
                "gemini-win-mcp",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error
            );
            return 1;
        }
    }
}
