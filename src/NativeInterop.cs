using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct Parameters
    {
        public uint InjectorVersion;
        public uint InjectorCompilationType;
        public IntPtr DllPath;
    }

    // Зеркало Win32-структуры SYSTEM_INFO (36 байта x86 / 48 байт x64). Имена типов и полей
    // Win32/NT намеренно не повторяются — они не должны попадать в бинарь как идентификаторы
    // метаданных (F-1, 2026-11-26). Соответствие (порядок полей определяет раскладку):
    //   Architecture = wProcessorArchitecture · Reserved = wReserved · PageSize = dwPageSize
    //   MinimumAddress = lpMinimumApplicationAddress · MaximumAddress = lpMaximumApplicationAddress
    //   ActiveProcessorMask = dwActiveProcessorMask · NumberOfProcessors = dwNumberOfProcessors
    //   ProcessorType = dwProcessorType · AllocationGranularity = dwAllocationGranularity
    //   Level = wProcessorLevel · Revision = wProcessorRevision
    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeSystemInfo
    {
        public ushort Architecture;
        public ushort Reserved;
        public uint PageSize;
        public IntPtr MinimumAddress;
        public IntPtr MaximumAddress;
        public IntPtr ActiveProcessorMask;
        public uint NumberOfProcessors;
        public uint ProcessorType;
        public uint AllocationGranularity;
        public ushort Level;
        public ushort Revision;
    }

    // Зеркало OSVERSIONINFOW (276 байт на обеих битностях). Соответствие:
    //   Size = dwOSVersionInfoSize · Major = dwMajorVersion · Minor = dwMinorVersion
    //   Build = dwBuildNumber · PlatformId = dwPlatformId · ServicePack = szCSDVersion
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct OsVersionInfo
    {
        public int Size;
        public int Major;
        public int Minor;
        public int Build;
        public int PlatformId;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string ServicePack;
    }


    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    internal delegate int EntryDelegate(ulong injectorVersion);

    // Некролог Фазы 1 (2026-11-17): здесь жил NativeImports — последний DllImport проекта
    // (kernel32!VirtualProtect, bootstrap-семя стаба). С отставкой стаба семя не нужно:
    // сборка больше не имеет НИ ОДНОГО статического нативного импорта (OQ-1 закрыт).
}