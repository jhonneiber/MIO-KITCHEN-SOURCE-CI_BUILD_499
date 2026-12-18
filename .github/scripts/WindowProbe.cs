using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

// Observe only windows owned by the target process. Never read edit controls.
public static class WindowProbe {
    delegate bool EnumProc(IntPtr window, IntPtr param);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc callback, IntPtr param);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, EnumProc callback, IntPtr param);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder text, int max);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder text, int max);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern bool PostMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
    static string Text(IntPtr window) { var s = new StringBuilder(512); GetWindowText(window, s, s.Capacity); return s.ToString(); }
    static string Class(IntPtr window) { var s = new StringBuilder(256); GetClassName(window, s, s.Capacity); return s.ToString(); }
    public static string[] Inspect(int pid, bool dismissError) {
        var findings = new List<string>();
        EnumWindows((top, unused) => {
            uint owner; GetWindowThreadProcessId(top, out owner);
            if (owner != (uint)pid || !IsWindowVisible(top)) return true;
            var children = new List<Tuple<IntPtr,string,string>>();
            EnumChildWindows(top, (child, ignored) => {
                string cls = Class(child);
                string label = cls.IndexOf("edit", StringComparison.OrdinalIgnoreCase) >= 0 ? "" : Text(child);
                children.Add(Tuple.Create(child, cls, label));
                return true;
            }, IntPtr.Zero);
            string title = Text(top);
            bool error = title.Equals("Error", StringComparison.OrdinalIgnoreCase);
            foreach (var child in children) if (child.Item3.IndexOf("Failed to check for new version", StringComparison.OrdinalIgnoreCase) >= 0) error = true;
            findings.Add("Ventana visible: clase=" + Class(top) + ", titulo=" + (error ? "Error" : "[omitido]"));
            if (error) {
                findings.Add("Diálogo de error detectado.");
                if (dismissError) foreach (var child in children) {
                    if (child.Item3.Equals("OK", StringComparison.OrdinalIgnoreCase)) {
                        findings.Add(PostMessage(child.Item1, 0x00F5, IntPtr.Zero, IntPtr.Zero) ? "Pulsación OK enviada." : "No se pudo enviar OK.");
                        break;
                    }
                }
            }
            return true;
        }, IntPtr.Zero);
        if (findings.Count == 0) findings.Add("No se observaron ventanas visibles del proceso en esta sesión.");
        return findings.ToArray();
    }
}
