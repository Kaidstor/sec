//go:build windows

package command

import "time"

func tryAgent([]string) (int, bool) { return 0, false }

func runWorkerSocket(string, time.Duration) int { return 2 }
