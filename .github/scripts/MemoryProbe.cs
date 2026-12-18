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
    public static string[] FindReferences(int pid, uint target) {
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) throw new Exception("No se pudo abrir la memoria: " + Marshal.GetLastWin32Error());
        var refs = new List<string>();
        try {
            // The original x86 image code range; only report small byte windows around
            // references to the exact message, never other memory or user data.
            for (long addr = 0x401000; addr < 0xd4c000 && refs.Count < 30; addr += 4096) {
                var data = new byte[4096]; UIntPtr read;
                if (!ReadProcessMemory(h, new IntPtr(addr), data, (UIntPtr)data.Length, out read)) continue;
                int count = (int)read.ToUInt64();
                for (int i = 16; i + 20 < count && refs.Count < 30; i++) {
                    uint value = BitConverter.ToUInt32(data, i);
                    if (value < target - 16 || value > target + 2) continue;
                    refs.Add(String.Format("Referencia 0x{0:X} a 0x{1:X}; bytes {2}", addr + i, value,
                        BitConverter.ToString(data, i - 16, 36)));
                }
            }
            return refs.ToArray();
        } finally { CloseHandle(h); }
    }

    public static string ReadCode(int pid, uint address) {
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) throw new Exception("No se pudo abrir la memoria: " + Marshal.GetLastWin32Error());
        try {
            var data = new byte[128]; UIntPtr read;
            if (!ReadProcessMemory(h, new IntPtr(address - 64), data, (UIntPtr)data.Length, out read) || read.ToUInt64() != (ulong)data.Length) return "no disponible";
            return BitConverter.ToString(data).Replace("-", "");
        } finally { CloseHandle(h); }
    }

}
