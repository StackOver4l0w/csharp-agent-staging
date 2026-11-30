#if DEBUG
using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class User32
    {
        // Имя Win32-API не входит в бинарь (R8.5 + F-1):
        // HashShowMessage = HashString("MessageBoxW") — соответствие живёт только здесь.
        private const uint HashShowMessage = 0xC9CF2F16u;

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate int ShowMessageDelegate(IntPtr hWnd, string text, string caption, uint type);

        public ShowMessageDelegate ShowMessage;
        public IntPtr ModuleHandle;

        private static User32 _cachedInstance;

        private User32(IntPtr moduleHandle, ShowMessageDelegate showMessage)
        {
            ModuleHandle = moduleHandle;
            ShowMessage = showMessage;
        }

        public static bool TryCreateUser32(out User32 instance)
        {
            if (_cachedInstance != null)
            {
                instance = _cachedInstance;
                return true;
            }

            instance = null;
            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("user32.dll");
            if (moduleHandle == IntPtr.Zero)
            {
                Kernel32 k32;
                if (Kernel32.TryCreateKernel32(out k32) && k32 != null)
                {
                    moduleHandle = k32.LoadModule("user32.dll");
                }
            }

            if (moduleHandle == IntPtr.Zero)
                return false;

            IntPtr ptrShowMessage = PebWalker.ResolveExportByHash(moduleHandle, HashShowMessage);
            if (ptrShowMessage == IntPtr.Zero)
                return false;

            var showMessage = (ShowMessageDelegate)Marshal.GetDelegateForFunctionPointer(ptrShowMessage, typeof(ShowMessageDelegate));

            _cachedInstance = new User32(moduleHandle, showMessage);
            instance = _cachedInstance;
            return true;
        }
    }
}
#endif