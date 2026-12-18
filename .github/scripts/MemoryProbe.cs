using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

// Read-only targeted search: reports addresses of a known message, not a dump.
public static class MemoryProbe {
    [StructLayout(LayoutKind.Sequential)]
    struct MEMORY_BASIC_INFORMATION {
        public IntPtr BaseAddress, AllocationBase;
        public uint AllocationProtect, alignment1;
        public UIntPtr RegionSize;
        public uint State, Protect, Type, alignment2;
    }
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError=true)] static extern UIntPtr VirtualQueryEx(IntPtr h, IntPtr address, out MEMORY_BASIC_INFORMATION info, UIntPtr size);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr address, byte[] buffer, UIntPtr length, out UIntPtr read);

    public static string[] Find(int pid) {
        IntPtr h = OpenProcess(0x0410, false, pid); // QUERY_INFORMATION | VM_READ
        if (h == IntPtr.Zero) throw new Exception("No se pudo abrir la memoria del proceso: " + Marshal.GetLastWin32Error());
        var found = new List<string>();
        byte[][] patterns = { Encoding.ASCII.GetBytes("Failed to check for new version"), Encoding.Unicode.GetBytes("Failed to check for new version") };
        var timer = Stopwatch.StartNew();
        try {
            long addr = 0x10000;
            while (addr < 0x80000000L && timer.Elapsed.TotalSeconds < 20 && found.Count < 20) {
                MEMORY_BASIC_INFORMATION info;
                if (VirtualQueryEx(h, new IntPtr(addr), out info, (UIntPtr)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION))) == UIntPtr.Zero) break;
                long start = info.BaseAddress.ToInt64();
                long size = (long)info.RegionSize.ToUInt64();
                if (size <= 0 || start + size <= addr) break;
                bool readable = info.State == 0x1000 && (info.Protect & 0x101) == 0 && (info.Protect & 0xff) != 0;
                if (readable) {
                    for (long offset = 0; offset < size && timer.Elapsed.TotalSeconds < 20 && found.Count < 20; offset += 1048576) {
                        int length = (int)Math.Min(1048576 + 128, size - offset);
                        var buffer = new byte[length]; UIntPtr bytes;
                        if (!ReadProcessMemory(h, new IntPtr(start + offset), buffer, (UIntPtr)length, out bytes)) continue;
                        int count = (int)bytes.ToUInt64();
                        for (int p = 0; p < patterns.Length; p++) {
                            byte[] pattern = patterns[p];
                            for (int i = 0; i + pattern.Length <= count && found.Count < 20; i++) {
                                if (buffer[i] != pattern[0]) continue;
                                int n = 1; while (n < pattern.Length && buffer[i+n] == pattern[n]) n++;
                                if (n == pattern.Length) found.Add(String.Format("{0}: dirección 0x{1:X}, región 0x{2:X}, tipo 0x{3:X}, protección 0x{4:X}", p == 0 ? "ASCII" : "UTF16", start + offset + i, start, info.Type, info.Protect));
                            }
                        }
                    }
                }
                addr = start + size;
            }
            return found.ToArray();
        } finally { CloseHandle(h); }
    }
}
