//go:build linux

package audit

import (
	"os"
	"strconv"
	"strings"
)

func caller() string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(os.Getppid()) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
