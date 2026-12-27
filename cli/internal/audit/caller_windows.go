//go:build windows

package audit

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// caller — имя родительского процесса (кто дернул sec: powershell, node,
// claude…). OpenProcess + QueryFullProcessImageName работает за O(1) без
// перечисления всех процессов ОС; Toolhelp32 остаётся запасным путём.
func caller() string {
	ppid := uint32(os.Getppid())
	if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, ppid); err == nil {
		defer windows.CloseHandle(h)
		buf := make([]uint16, 1024)
		size := uint32(len(buf))
		if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err == nil && size > 0 {
			name := filepath.Base(windows.UTF16ToString(buf[:size]))
			return trimExeSuffix(name)
		}
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if pe.ProcessID == ppid {
			return trimExeSuffix(windows.UTF16ToString(pe.ExeFile[:]))
		}
	}
	return ""
}

func trimExeSuffix(name string) string {
	if len(name) > 4 && strings.EqualFold(name[len(name)-4:], ".exe") {
		return name[:len(name)-4]
	}
	return name
}
