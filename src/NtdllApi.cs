using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class NtdllApi
    {
        // Имена NT-API не входят в бинарь ни литералами, ни идентификаторами (R8.5 + F-1,
        // 2026-11-26): соответствие живёт только в этом комментарии.
        //   HashQueryOsVersion  = HashString("RtlGetVersion")
        //   HashAllocateMemory  = HashString("NtAllocateVirtualMemory")
        // OQ-2 (2026-11-18): удалены мёртвые NtQuerySystemInformation (умер после WOW64-фикса
        // MachineArch), RtlAllocateHeap и RtlFreeHeap (жили как задел, ни одного вызова).
        // Bootstrap-константа 0xE47184E7 (NtQueryInformationThread) — в PebWalker.
        private const uint HashQueryOsVersion = 0x0487A329u;
        private const uint HashAllocateMemory = 0x06824E38u;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int QueryOsVersionDelegate(ref OsVersionInfo versionInfo);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int AllocateMemoryDelegate(IntPtr processHandle, ref IntPtr baseAddress, IntPtr zeroBits, ref UIntPtr regionSize, uint allocationType, uint protect);

        public QueryOsVersionDelegate QueryOsVersion;
        public AllocateMemoryDelegate AllocateMemory;

        public IntPtr ModuleHandle;
        private static NtdllApi _cached;

        private NtdllApi(
            IntPtr moduleHandle,
            QueryOsVersionDelegate queryOsVersion,
            AllocateMemoryDelegate allocateMemory)
        {
            ModuleHandle = moduleHandle;
            QueryOsVersion = queryOsVersion;
            AllocateMemory = allocateMemory;
        }

        public static bool TryCreateNtdll(out NtdllApi instance)
        {
            if (_cached != null)
            {
                instance = _cached;
                return true;
            }
            instance = null;

            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("ntdll.dll");
            if (moduleHandle == IntPtr.Zero)
                return false;

            IntPtr ptrQueryOsVersion = PebWalker.ResolveExportByHash(moduleHandle, HashQueryOsVersion);
            if (ptrQueryOsVersion == IntPtr.Zero)
                return false;
            var queryOsVersion = (QueryOsVersionDelegate)Marshal.GetDelegateForFunctionPointer(ptrQueryOsVersion, typeof(QueryOsVersionDelegate));

            IntPtr ptrAllocateMemory = PebWalker.ResolveExportByHash(moduleHandle, HashAllocateMemory);
            if (ptrAllocateMemory == IntPtr.Zero)
                return false;
            var allocateMemory = (AllocateMemoryDelegate)Marshal.GetDelegateForFunctionPointer(ptrAllocateMemory, typeof(AllocateMemoryDelegate));

            _cached = new NtdllApi(
                moduleHandle,
                queryOsVersion,
                allocateMemory
            );

            instance = _cached;
            return true;
        }
    }
}
