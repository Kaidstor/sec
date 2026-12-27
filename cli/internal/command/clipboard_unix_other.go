//go:build !darwin && !windows

package command

import "errors"

func pasteboardWriteConcealed(string) error {
	return errors.New("NSPasteboard доступен только на macOS")
}
