using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class AdvApi
    {
        // Имя Win32-API не входит в бинарь ни литералом, ни идентификатором (R8.5 + F-1):
        // HashQueryRegistryValue = HashString("RegGetValueW") — соответствие живёт только здесь.
        private const uint HashQueryRegistryValue = 0x13721AC3u;

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate int QueryRegistryValueDelegate(IntPtr hkey, string lpSubKey, string lpValue, uint dwFlags, out uint pdwType, byte[] pvData, ref uint pcbData);

        public QueryRegistryValueDelegate QueryRegistryValue;
        public IntPtr ModuleHandle;

        private static AdvApi _cached; // R8 (2026-11-18): static-кэш по канону Kernel32/NtdllApi/User32

        private AdvApi(IntPtr moduleHandle, QueryRegistryValueDelegate queryRegistryValue){
            ModuleHandle = moduleHandle;
            QueryRegistryValue = queryRegistryValue;
        }

        public static bool TryCreateAdvApi(out AdvApi instance)
        {
            if (_cached != null)
            {
                instance = _cached;
                return true;
            }
            instance = null;
            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("advapi32.dll");
            if (moduleHandle == IntPtr.Zero)
                return false;

            IntPtr ptrQueryRegistryValue = PebWalker.ResolveExportByHash(moduleHandle, HashQueryRegistryValue);
            if (ptrQueryRegistryValue == IntPtr.Zero)
                return false;

            QueryRegistryValueDelegate queryRegistryValue = (QueryRegistryValueDelegate)Marshal.GetDelegateForFunctionPointer(ptrQueryRegistryValue, typeof(QueryRegistryValueDelegate));

            _cached = new AdvApi(moduleHandle, queryRegistryValue);
            instance = _cached;

            return true;
        }
    }
}
