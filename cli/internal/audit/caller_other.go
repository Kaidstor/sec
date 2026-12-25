//go:build !windows && !darwin && !linux

package audit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func caller() string {
	out, err := exec.Command("ps", "-o", "comm=", "-p", strconv.Itoa(os.Getppid())).Output()
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(out))
	if s == "" {
		return ""
	}
	return filepath.Base(s)
}
