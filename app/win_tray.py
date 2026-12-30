"""Dependency-free native Windows System Tray Icon (Win32 Shell_NotifyIconW via ctypes)."""

from __future__ import annotations

import ctypes
import os
import sys
import threading
from ctypes import wintypes
from pathlib import Path
from typing import Callable, Optional

IS_WIN32 = sys.platform == "win32"

if IS_WIN32:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    # Win32 constants
    WM_DESTROY = 0x0002
    WM_CLOSE = 0x0010
    WM_COMMAND = 0x0111
    WM_USER = 0x0400
    WM_TRAY = WM_USER + 20
    WM_LBUTTONUP = 0x0202
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205
    WM_CONTEXTMENU = 0x007B

    NIM_ADD = 0x00000000
    NIM_MODIFY = 0x00000001
    NIM_DELETE = 0x00000002

    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004
    NIF_INFO = 0x00000010
    NIIF_INFO = 0x00000001

    IMAGE_ICON = 1
    LR_LOADFROMFILE = 0x00000010
    LR_DEFAULTSIZE = 0x00000040
    IDI_APPLICATION = 32512

    MF_STRING = 0x00000000
    MF_SEPARATOR = 0x00000800
    TPM_RIGHTBUTTON = 0x0002
    TPM_BOTTOMALIGN = 0x0020
    TPM_LEFTALIGN = 0x0000
    MFS_DEFAULT = 0x00001000

    CMD_OPEN = 1001
    CMD_LOG = 1002
    CMD_EXIT = 1003

    WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", GUID),
            ("hBalloonIcon", wintypes.HICON),
        ]

    # 64-bit-safe signatures
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE

    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    user32.RegisterClassW.restype = wintypes.ATOM

    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND

    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = ctypes.c_ssize_t

    user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = wintypes.BOOL

    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.TranslateMessage.restype = wintypes.BOOL

    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = ctypes.c_ssize_t

    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL

    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None

    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL

    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL

    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = wintypes.HMENU

    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.AppendMenuW.restype = wintypes.BOOL

    user32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
    user32.SetMenuDefaultItem.restype = wintypes.BOOL

    user32.TrackPopupMenu.argtypes = [
        wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int,
        ctypes.c_int, wintypes.HWND, wintypes.LPVOID,
    ]
    user32.TrackPopupMenu.restype = wintypes.BOOL

    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    user32.DestroyMenu.restype = wintypes.BOOL

    user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    user32.GetCursorPos.restype = wintypes.BOOL

    user32.LoadImageW.argtypes = [
        wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
        ctypes.c_int, ctypes.c_int, wintypes.UINT,
    ]
    user32.LoadImageW.restype = wintypes.HANDLE

    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
    user32.LoadIconW.restype = wintypes.HICON

    user32.DestroyIcon.argtypes = [wintypes.HICON]
    user32.DestroyIcon.restype = wintypes.BOOL

    user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterWindowMessageW.restype = wintypes.UINT

    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL


class WinTrayIcon:
    """Windows taskbar notification-area icon with open/log/exit context menu."""

    def __init__(
        self,
        url: str,
        version: str,
        on_open: Callable[[], None],
        on_exit: Callable[[], None],
        ico_path: Optional[Path] = None,
        log_path: Optional[Path] = None,
        show_balloon: bool = True,
    ) -> None:
        self.url = url
        self.version = version
        self.on_open = on_open
        self.on_exit = on_exit
        self.ico_path = ico_path
        self.log_path = log_path
        self.show_balloon = show_balloon

        self.hwnd: int = 0
        self.hicon: int = 0
        self._owns_icon: bool = False
        self.icon_added: bool = False
        self._exiting: bool = False
        self._taskbar_created_msg: int = 0
        self._wndproc_ref = None
        self._ready = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._class_name = f"OpsShieldTrayWnd_{os.getpid()}_{id(self)}"

    def start(self, timeout: float = 3.0) -> bool:
        if not IS_WIN32:
            return False
        if self._thread and self._thread.is_alive():
            return self.icon_added
        self._ready.clear()
        self._thread = threading.Thread(target=self._run_loop, name="OpsShieldWinTray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=timeout)
        return self.icon_added

    def stop(self, timeout: float = 2.0) -> None:
        if not IS_WIN32:
            return
        self._exiting = True
        hwnd = self.hwnd
        if hwnd:
            try:
                user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=timeout)

    def _load_icon(self) -> tuple[int, bool]:
        if self.ico_path and Path(self.ico_path).is_file():
            h = user32.LoadImageW(
                None,
                str(self.ico_path),
                IMAGE_ICON,
                0,
                0,
                LR_LOADFROMFILE | LR_DEFAULTSIZE,
            )
            if h:
                return int(h), True
        # Fallback to default application icon
        h_def = user32.LoadIconW(None, ctypes.cast(IDI_APPLICATION, wintypes.LPCWSTR))
        return int(h_def or 0), False

    def _build_nid(self, with_balloon: bool = False) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self.hwnd
        nid.uID = 1
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = WM_TRAY
        nid.hIcon = self.hicon
        tip = f"OpsShield 御盾 v{self.version}（运行中 · 左键打开 / 右键退出）"
        nid.szTip = tip[:127]
        if with_balloon:
            nid.uFlags |= NIF_INFO
            nid.szInfoTitle = "OpsShield 御盾已在右下角运行"
            nid.szInfo = "关闭窗口后服务仍在托盘守护；左键重开窗口，右键可彻底退出。"
            nid.dwInfoFlags = NIIF_INFO
        return nid

    def _add_icon(self, with_balloon: bool = False) -> bool:
        if not self.hwnd:
            return False
        nid = self._build_nid(with_balloon=with_balloon)
        ok = bool(shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))
        self.icon_added = ok
        return ok

    def _delete_icon(self) -> None:
        if not self.hwnd or not self.icon_added:
            return
        try:
            nid = NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
            nid.hWnd = self.hwnd
            nid.uID = 1
            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
        except Exception:
            pass
        self.icon_added = False

    def _show_context_menu(self) -> None:
        menu = user32.CreatePopupMenu()
        if not menu:
            return
        try:
            user32.AppendMenuW(menu, MF_STRING, CMD_OPEN, "打开御盾窗口")
            user32.SetMenuDefaultItem(menu, CMD_OPEN, 0)
            if self.log_path:
                user32.AppendMenuW(menu, MF_STRING, CMD_LOG, "查看运行日志 (opsshield.log)")
            user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
            user32.AppendMenuW(menu, MF_STRING, CMD_EXIT, "彻底退出 OpsShield")

            pt = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(self.hwnd)
            user32.TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON, pt.x, pt.y, 0, self.hwnd, None)
            user32.PostMessageW(self.hwnd, 0, 0, 0)
        finally:
            user32.DestroyMenu(menu)

    def _handle_open(self) -> None:
        threading.Thread(target=self.on_open, daemon=True).start()

    def _handle_log(self) -> None:
        if self.log_path and Path(self.log_path).is_file():
            try:
                os.startfile(str(self.log_path))  # type: ignore[attr-defined]
            except Exception:
                pass

    def _handle_exit(self) -> None:
        if self._exiting:
            return
        self._exiting = True
        self._delete_icon()
        threading.Thread(target=self.on_exit, daemon=True).start()
        if self.hwnd:
            user32.DestroyWindow(self.hwnd)

    def _wndproc(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        if self._taskbar_created_msg and msg == self._taskbar_created_msg:
            self._add_icon(with_balloon=False)
            return 0
        if msg == WM_TRAY:
            event = lparam & 0xFFFF
            if event in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                self._handle_open()
            elif event in (WM_RBUTTONUP, WM_CONTEXTMENU):
                self._show_context_menu()
            return 0
        if msg == WM_COMMAND:
            cmd = wparam & 0xFFFF
            if cmd == CMD_OPEN:
                self._handle_open()
            elif cmd == CMD_LOG:
                self._handle_log()
            elif cmd == CMD_EXIT:
                self._handle_exit()
            return 0
        if msg == WM_CLOSE:
            self._delete_icon()
            user32.DestroyWindow(hwnd)
            return 0
        if msg == WM_DESTROY:
            self._delete_icon()
            user32.PostQuitMessage(0)
            return 0
        return int(user32.DefWindowProcW(hwnd, msg, wparam, lparam))

    def _run_loop(self) -> None:
        try:
            hinst = kernel32.GetModuleHandleW(None)
            self._taskbar_created_msg = int(user32.RegisterWindowMessageW("TaskbarCreated"))
            self._wndproc_ref = WNDPROC(self._wndproc)

            wc = WNDCLASSW()
            wc.lpfnWndProc = self._wndproc_ref
            wc.hInstance = hinst
            wc.lpszClassName = self._class_name
            user32.RegisterClassW(ctypes.byref(wc))

            hwnd = user32.CreateWindowExW(
                0,
                self._class_name,
                "OpsShieldTray",
                0,
                0,
                0,
                0,
                0,
                None,
                None,
                hinst,
                None,
            )
            self.hwnd = int(hwnd or 0)
            if not self.hwnd:
                self._ready.set()
                return

            self.hicon, self._owns_icon = self._load_icon()
            self._add_icon(with_balloon=self.show_balloon)
            self._ready.set()

            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception as exc:
            print(f"[WARN] Windows 系统托盘初始化异常: {exc}")
            self._ready.set()
        finally:
            self._delete_icon()
            if self._owns_icon and self.hicon:
                try:
                    user32.DestroyIcon(self.hicon)
                except Exception:
                    pass
                self.hicon = 0
            self.hwnd = 0
