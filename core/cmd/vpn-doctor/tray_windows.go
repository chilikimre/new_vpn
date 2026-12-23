//go:build windows

package main

import (
	"runtime"
	"syscall"
	"unsafe"
)

const (
	wmDestroy     = 0x0002
	wmCommand     = 0x0111
	wmClose       = 0x0010
	wmQueryEnd    = 0x0011
	wmEndSession  = 0x0016
	wmApp         = 0x8000
	wmTrayIcon    = wmApp + 1
	wmLButtonUp   = 0x0202
	wmLButtonDbl  = 0x0203
	wmRButtonUp   = 0x0205
	nimAdd        = 0x00000000
	nimModify     = 0x00000001
	nimDelete     = 0x00000002
	nifMessage    = 0x00000001
	nifIcon       = 0x00000002
	nifTip        = 0x00000004
	mfString      = 0x00000000
	mfSeparator   = 0x00000800
	tpmBottomAlign = 0x0020
	tpmLeftAlign   = 0x0000
	idiApplication = 32512

	cmdOpenUI     = 1001
	cmdDisconnect = 1002
	cmdQuit       = 1003
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	user32                   = syscall.NewLazyDLL("user32.dll")
	shell32                  = syscall.NewLazyDLL("shell32.dll")
	procGetModuleHandleW     = kernel32.NewProc("GetModuleHandleW")
	procSetConsoleCtrl       = kernel32.NewProc("SetConsoleCtrlHandler")
	procRegisterClassExW     = user32.NewProc("RegisterClassExW")
	procCreateWindowExW      = user32.NewProc("CreateWindowExW")
	procDefWindowProcW       = user32.NewProc("DefWindowProcW")
	procDestroyWindow        = user32.NewProc("DestroyWindow")
	procPostQuitMessage      = user32.NewProc("PostQuitMessage")
	procPostMessageW         = user32.NewProc("PostMessageW")
	procGetMessageW          = user32.NewProc("GetMessageW")
	procTranslateMessage     = user32.NewProc("TranslateMessage")
	procDispatchMessageW     = user32.NewProc("DispatchMessageW")
	procLoadIconW            = user32.NewProc("LoadIconW")
	procCreatePopupMenu      = user32.NewProc("CreatePopupMenu")
	procAppendMenuW          = user32.NewProc("AppendMenuW")
	procTrackPopupMenu       = user32.NewProc("TrackPopupMenu")
	procDestroyMenu          = user32.NewProc("DestroyMenu")
	procGetCursorPos         = user32.NewProc("GetCursorPos")
	procSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	procShellNotifyIconW     = shell32.NewProc("Shell_NotifyIconW")
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   syscall.Handle
	Icon       syscall.Handle
	Cursor     syscall.Handle
	Background syscall.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     syscall.Handle
}

type point struct {
	X, Y int32
}

type msg struct {
	Hwnd    syscall.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type notifyIconData struct {
	CbSize           uint32
	HWnd             syscall.Handle
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            syscall.Handle
	SzTip            [128]uint16
}

type trayCallbacks struct {
	onOpen       func()
	onDisconnect func()
	onQuit       func()
}

var (
	activeTrayCB   trayCallbacks
	activeTrayHwnd syscall.Handle
)

// installShutdownHook перехватывает закрытие консоли, выход из системы и выключение ПК на Windows,
// чтобы гарантированно выключить системный прокси и остановить sing-box.
func installShutdownHook(cleanup func()) {
	cb := syscall.NewCallback(func(ctrlType uintptr) uintptr {
		// CTRL_C_EVENT(0), CTRL_BREAK_EVENT(1), CTRL_CLOSE_EVENT(2), CTRL_LOGOFF_EVENT(5), CTRL_SHUTDOWN_EVENT(6)
		cleanup()
		return 0
	})
	_, _, _ = procSetConsoleCtrl.Call(cb, 1)
}

// startSystemTray запускает системную иконку в трее Windows в отдельной горутине (с заблокированным OS-потоком).
// Возвращает функцию остановки, которая убирает иконку из трея.
func startSystemTray(tooltip string, onOpen, onDisconnect, onQuit func()) func() {
	activeTrayCB = trayCallbacks{
		onOpen:       onOpen,
		onDisconnect: onDisconnect,
		onQuit:       onQuit,
	}

	ready := make(chan syscall.Handle, 1)
	go runTrayLoop(tooltip, ready)
	hwnd := <-ready
	activeTrayHwnd = hwnd

	return func() {
		if hwnd != 0 {
			_, _, _ = procPostMessageW.Call(uintptr(hwnd), wmClose, 0, 0)
		}
	}
}

func runTrayLoop(tooltip string, ready chan<- syscall.Handle) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	className, _ := syscall.UTF16PtrFromString("NewVPNTrayWindowClass")
	windowName, _ := syscall.UTF16PtrFromString("Умный VPN")

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hIcon, _, _ := procLoadIconW.Call(0, uintptr(idiApplication))

	wc := wndClassEx{
		Size:      uint32(unsafe.Sizeof(wndClassEx{})),
		WndProc:   syscall.NewCallback(trayWndProc),
		Instance:  syscall.Handle(hInst),
		Icon:      syscall.Handle(hIcon),
		IconSm:    syscall.Handle(hIcon),
		ClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwndRaw, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(windowName)),
		0,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	hwnd := syscall.Handle(hwndRaw)
	if hwnd == 0 {
		ready <- 0
		return
	}

	var nid notifyIconData
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTrayIcon
	nid.HIcon = syscall.Handle(hIcon)
	tipUTF16, _ := syscall.UTF16FromString(tooltip)
	copy(nid.SzTip[:], tipUTF16)

	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	ready <- hwnd

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func trayWndProc(hwnd syscall.Handle, uMsg uint32, wParam, lParam uintptr) uintptr {
	switch uMsg {
	case wmTrayIcon:
		switch lParam {
		case wmLButtonUp, wmLButtonDbl:
			if activeTrayCB.onOpen != nil {
				go activeTrayCB.onOpen()
			}
		case wmRButtonUp:
			showTrayMenu(hwnd)
		}
		return 0
	case wmCommand:
		switch uint32(wParam & 0xffff) {
		case cmdOpenUI:
			if activeTrayCB.onOpen != nil {
				go activeTrayCB.onOpen()
			}
		case cmdDisconnect:
			if activeTrayCB.onDisconnect != nil {
				go activeTrayCB.onDisconnect()
			}
		case cmdQuit:
			if activeTrayCB.onQuit != nil {
				go activeTrayCB.onQuit()
			}
		}
		return 0
	case wmQueryEnd:
		return 1
	case wmEndSession:
		if wParam != 0 && activeTrayCB.onQuit != nil {
			activeTrayCB.onQuit()
		}
		return 0
	case wmClose:
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(uMsg), wParam, lParam)
	return ret
}

func showTrayMenu(hwnd syscall.Handle) {
	menuRaw, _, _ := procCreatePopupMenu.Call()
	if menuRaw == 0 {
		return
	}
	defer procDestroyMenu.Call(menuRaw)

	openText, _ := syscall.UTF16PtrFromString("Открыть Умный VPN")
	discText, _ := syscall.UTF16PtrFromString("Отключить VPN")
	quitText, _ := syscall.UTF16PtrFromString("Выход")

	_, _, _ = procAppendMenuW.Call(menuRaw, mfString, cmdOpenUI, uintptr(unsafe.Pointer(openText)))
	_, _, _ = procAppendMenuW.Call(menuRaw, mfString, cmdDisconnect, uintptr(unsafe.Pointer(discText)))
	_, _, _ = procAppendMenuW.Call(menuRaw, mfSeparator, 0, 0)
	_, _, _ = procAppendMenuW.Call(menuRaw, mfString, cmdQuit, uintptr(unsafe.Pointer(quitText)))

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(uintptr(hwnd))
	_, _, _ = procTrackPopupMenu.Call(
		menuRaw,
		tpmLeftAlign|tpmBottomAlign,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		uintptr(hwnd),
		0,
	)
	_, _, _ = procPostMessageW.Call(uintptr(hwnd), 0, 0, 0)
}
