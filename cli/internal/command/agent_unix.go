//go:build !windows

package command

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kaidstor/sec/internal/audit"
	"github.com/kaidstor/sec/internal/keyring"
	"github.com/kaidstor/sec/internal/store"
)

const defaultAgentIdle = 5 * time.Minute

func agentSocketPath() (string, error) {
	if custom := os.Getenv("SEC_AGENT_SOCKET"); custom != "" {
		return custom, nil
	}
	baseTmp := os.TempDir()
	// На macOS sun_path ограничен 104 байтами; при длинном TMPDIR используем /tmp.
	if len(baseTmp) > 64 {
		baseTmp = "/tmp"
	}
	dir := filepath.Join(baseTmp, fmt.Sprintf("sec-agent-%d", os.Getuid()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("небезопасные права каталога агента %s", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Getuid()) {
		return "", fmt.Errorf("чужой владелец каталога агента %s", dir)
	}

	h := sha256.New()
	absStore, err := filepath.Abs(store.Path())
	if err != nil {
		absStore = store.Path()
	}
	h.Write([]byte(absStore))
	h.Write([]byte{0})
	if k := os.Getenv("SEC_KEY"); k != "" {
		kh := sha256.Sum256([]byte(k))
		h.Write([]byte("env:"))
		h.Write(kh[:])
	} else {
		h.Write([]byte("os:"))
		h.Write([]byte(keyring.OSName()))
		h.Write([]byte{0})
		h.Write([]byte(keyring.FilePath()))
	}
	h.Write([]byte{0})
	h.Write([]byte(version))
	name := hex.EncodeToString(h.Sum(nil)[:8]) + ".sock"
	return filepath.Join(dir, name), nil
}

func isAgentEligible(args []string) (eligible bool, needsStdin bool) {
	if len(args) == 0 || strings.HasPrefix(args[0], "__") {
		return false, false
	}
	asJSON, rest := splitGlobalFlags(args)
	if len(rest) == 0 {
		return false, false
	}
	for _, a := range rest {
		if a == "-h" || a == "--help" {
			return false, false
		}
	}
	cmd := rest[0]
	if c, ok := commandAliases[cmd]; ok {
		cmd = c
	}
	switch cmd {
	case "version":
		return len(rest) == 1, false
	case "ls":
		return asJSON, false
	case "history":
		return asJSON, false
	case "get":
		for _, a := range rest[1:] {
			if a == "--once" || a == "-once" || a == "--out" || a == "-out" ||
				strings.HasPrefix(a, "--out=") || strings.HasPrefix(a, "-out=") ||
				a == "--clear-after" || a == "-clear-after" ||
				strings.HasPrefix(a, "--clear-after=") || strings.HasPrefix(a, "-clear-after=") {
				return false, false
			}
		}
		return true, false
	case "otp":
		return true, false
	case "gen", "undo", "redo":
		return true, false
	case "rm":
		for _, a := range rest[1:] {
			if a == "--all" || a == "-all" {
				return false, false
			}
		}
		return true, false
	case "meta":
		for _, a := range rest[1:] {
			if strings.HasPrefix(a, "-") {
				return true, false
			}
		}
		return false, false
	case "set":
		for _, a := range rest[1:] {
			if a == "--from-file" || a == "-from-file" || strings.HasPrefix(a, "--from-file=") ||
				a == "--clipboard" || a == "-clipboard" || a == "--clear" || a == "-clear" {
				return false, false
			}
		}
		for _, a := range rest[1:] {
			if a == "--stdin" || a == "-stdin" {
				return true, true
			}
		}
		if stdinPiped() {
			return true, true
		}
		return false, false
	default:
		return false, false
	}
}

// tryAgent пытается выполнить команду через локальный фоновый сокет-агент
// (sec __worker --socket ...), чтобы повторные вызовы CLI не тратили ~20 мс
// на Keychain и открытие SQLite. Если агент ещё не запущен — запускает его
// в фоне без задержки и отдаёт этот вызов обычному локальному пути.
func tryAgent(origArgs []string) (int, bool) {
	if os.Getenv("SEC_NO_AGENT") != "" {
		return 0, false
	}
	// В go test (SEC_TEST_ARGS) фоновый демон не спавним, пока тест сам не задаст SEC_AGENT_SOCKET.
	if os.Getenv("SEC_TEST_ARGS") != "" && os.Getenv("SEC_AGENT_SOCKET") == "" {
		return 0, false
	}
	eligible, needsStdin := isAgentEligible(origArgs)
	if !eligible {
		return 0, false
	}
	sock, err := agentSocketPath()
	if err != nil {
		return 0, false
	}

	conn, err := net.DialTimeout("unix", sock, 50*time.Millisecond)
	if err != nil {
		spawnAgentBackground(sock)
		return 0, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	req := workerRequest{
		ID:     json.RawMessage("1"),
		Args:   origArgs,
		Caller: audit.Caller(),
	}
	var drainedStdin []byte
	if needsStdin {
		data, rerr := io.ReadAll(os.Stdin)
		if rerr != nil {
			return 0, false
		}
		drainedStdin = data
		req.Stdin = string(data)
		req.HasStdin = true
	}
	restoreStdin := func() {
		if needsStdin {
			cmdStdin = bytes.NewReader(drainedStdin)
		}
	}

	payload, err := json.Marshal(req)
	if err != nil {
		restoreStdin()
		return 0, false
	}
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		restoreStdin()
		return 0, false
	}

	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		restoreStdin()
		return 0, false
	}
	var fb struct {
		Fallback bool `json:"fallback"`
	}
	if err := json.Unmarshal(line, &fb); err != nil {
		restoreStdin()
		return 0, false
	}
	if fb.Fallback {
		restoreStdin()
		return 0, false
	}
	var res workerResult
	if err := json.Unmarshal(line, &res); err != nil {
		restoreStdin()
		return 0, false
	}
	if res.Stdout != "" {
		_, _ = io.WriteString(realStdout, res.Stdout)
	}
	if res.Stderr != "" {
		_, _ = io.WriteString(os.Stderr, res.Stderr)
	}
	return res.Exit, true
}

func spawnAgentBackground(sock string) {
	if os.Getenv("SEC_AGENT_SOCKET") != "" {
		return
	}
	exe, err := os.Executable()
	if err != nil || strings.HasSuffix(exe, ".test") {
		return
	}
	cmd := exec.Command(exe, "__worker", "--socket", sock, "--idle", defaultAgentIdle.String())
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	_ = cmd.Start()
}

func runWorkerSocket(sock string, idle time.Duration) int {
	if idle <= 0 {
		idle = defaultAgentIdle
	}
	dir := filepath.Dir(sock)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 2
	}
	// Проверяем, не слушает ли уже живой агент этот сокет.
	if c, err := net.DialTimeout("unix", sock, 30*time.Millisecond); err == nil {
		_ = c.Close()
		return 0
	}
	_ = os.Remove(sock)

	oldMask := syscall.Umask(0o077)
	ln, err := net.Listen("unix", sock)
	syscall.Umask(oldMask)
	if err != nil {
		return 2
	}
	_ = os.Chmod(sock, 0o600)
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sock)
	}()

	w := &worker{caller: audit.Caller()}
	defer w.cache.Close()

	// Предпрогрев ключа и каталога в фоне сразу после старта агента,
	// чтобы следующий CLI-вызов получил ответ мгновенно.
	go func() {
		w.mu.Lock()
		_ = w.cache.WithSnapshot(func(_ *store.Store, _ []byte, _ uint64) error { return nil })
		w.mu.Unlock()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	var (
		timerMu sync.Mutex
		timer   = time.AfterFunc(idle, func() { _ = ln.Close() })
	)
	defer timer.Stop()
	resetIdle := func() {
		timerMu.Lock()
		timer.Reset(idle)
		timerMu.Unlock()
	}

	go func() {
		<-sigCh
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			return 0
		}
		resetIdle()
		go func(c net.Conn) {
			defer c.Close()
			if !sameUIDPeer(c) {
				return
			}
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			line, rerr := bufio.NewReaderSize(c, 64*1024).ReadBytes('\n')
			trimmed := bytes.TrimSpace(line)
			if rerr != nil && len(trimmed) == 0 {
				return
			}
			var req workerRequest
			if err := json.Unmarshal(trimmed, &req); err != nil {
				out, _ := json.Marshal(workerFallback{ID: json.RawMessage("null"), Fallback: true})
				_, _ = c.Write(append(out, '\n'))
				return
			}
			id := req.ID
			if len(id) == 0 {
				id = json.RawMessage("null")
			}
			rep := w.handle(req)
			var out []byte
			if rep.fallback {
				out, _ = json.Marshal(workerFallback{ID: id, Fallback: true})
			} else {
				out, _ = json.Marshal(workerResult{
					ID:        id,
					Exit:      rep.exit,
					Stdout:    rep.stdout,
					Stderr:    rep.stderr,
					Gen:       rep.gen,
					Unchanged: rep.unchanged,
				})
			}
			_, _ = c.Write(append(out, '\n'))
			resetIdle()
			if !rep.fallback {
				_, rest := splitGlobalFlags(req.Args)
				if len(rest) > 0 {
					go recordUsage(rest)
				}
			}
		}(conn)
	}
}
