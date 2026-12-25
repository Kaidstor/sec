package command

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kaidstor/sec/internal/audit"
)

type workerClient struct {
	t   *testing.T
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
	seq int
}

func startWorker(t *testing.T) *workerClient {
	t.Helper()
	cmd := secCmd("", "__worker")
	cmd.Stdin = nil
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	wc := &workerClient{t: t, cmd: cmd, in: in, out: bufio.NewReader(out)}
	t.Cleanup(func() {
		_ = in.Close()
		_ = cmd.Wait()
	})
	return wc
}

type workerWireResp struct {
	ID       int    `json:"id"`
	Exit     int    `json:"exit"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	Fallback bool   `json:"fallback"`
}

func (wc *workerClient) call(args ...string) workerWireResp {
	wc.t.Helper()
	wc.seq++
	req, _ := json.Marshal(map[string]any{"id": wc.seq, "args": args})
	if _, err := wc.in.Write(append(req, '\n')); err != nil {
		wc.t.Fatalf("write worker req: %v", err)
	}
	line, err := wc.out.ReadBytes('\n')
	if err != nil {
		wc.t.Fatalf("read worker resp: %v", err)
	}
	var resp workerWireResp
	if err := json.Unmarshal(line, &resp); err != nil {
		wc.t.Fatalf("unmarshal worker resp %q: %v", string(line), err)
	}
	if resp.ID != wc.seq {
		wc.t.Fatalf("id mismatch: got %d want %d", resp.ID, wc.seq)
	}
	return resp
}

func TestWorkerReadsAndCacheInvalidation(t *testing.T) {
	dir := cliEnv(t)

	// Пока стора нет — воркер отдаёт fallback
	wc := startWorker(t)
	if r := wc.call("ls", "--json"); !r.Fallback {
		t.Fatalf("ожидался fallback при отсутствии стора: %+v", r)
	}

	// Заводим данные через внешний процесс
	if r := secProc(t, "secret-value-v1", "set", "app/TOKEN"); r.code != 0 {
		t.Fatalf("set v1: %+v", r)
	}
	if r := secProc(t, "secret-value-v2", "set", "app/TOKEN"); r.code != 0 {
		t.Fatalf("set v2: %+v", r)
	}
	if r := secProc(t, "JBSWY3DPEHPK3PXP", "set", "app/TOTP"); r.code != 0 {
		t.Fatalf("set totp: %+v", r)
	}
	if r := secProc(t, "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=0", "set", "app/HOTP"); r.code != 0 {
		t.Fatalf("set hotp: %+v", r)
	}
	binFile := filepath.Join(dir, "cert.bin")
	_ = os.WriteFile(binFile, []byte{0, 1, 2, 3, 0xff}, 0o600)
	if r := secProc(t, "", "set", "app/CERT", "--from-file", binFile); r.code != 0 {
		t.Fatalf("set bin: %+v", r)
	}

	// 1. ls --json совпадает с обычным CLI и кэшируется на повторе
	wantLS := secProc(t, "", "ls", "--json")
	gotLS := wc.call("ls", "--json")
	if gotLS.Fallback || gotLS.Exit != 0 || gotLS.Stdout != wantLS.stdout {
		t.Fatalf("ls --json:\ngot  %+v\nwant %q", gotLS, wantLS.stdout)
	}
	gotLS2 := wc.call("ls", "--json")
	if gotLS2.Stdout != wantLS.stdout {
		t.Fatalf("повторный ls --json разошёлся: %q", gotLS2.Stdout)
	}

	// 2. get --json совпадает с обычным CLI
	wantGet := secProc(t, "", "get", "app/TOKEN", "--json")
	gotGet := wc.call("get", "app/TOKEN", "--json")
	if gotGet.Fallback || gotGet.Exit != 0 || gotGet.Stdout != wantGet.stdout {
		t.Fatalf("get --json:\ngot  %+v\nwant %q", gotGet, wantGet.stdout)
	}

	// 3. get --peek (текст и бинарь)
	wantPeek := secProc(t, "", "get", "app/TOKEN", "--peek")
	gotPeek := wc.call("get", "app/TOKEN", "--peek")
	if gotPeek.Fallback || gotPeek.Exit != 0 || gotPeek.Stdout != wantPeek.stdout {
		t.Fatalf("get --peek:\ngot  %+v\nwant %q", gotPeek, wantPeek.stdout)
	}
	wantBinPeek := secProc(t, "", "get", "app/CERT", "--peek")
	gotBinPeek := wc.call("get", "app/CERT", "--peek")
	if gotBinPeek.Fallback || gotBinPeek.Exit != 0 || gotBinPeek.Stdout != wantBinPeek.stdout {
		t.Fatalf("get binary --peek:\ngot  %+v\nwant %q", gotBinPeek, wantBinPeek.stdout)
	}

	// 4. otp --json: TOTP обрабатывается, HOTP уходит в fallback
	gotTOTP := wc.call("otp", "app/TOTP", "--json")
	if gotTOTP.Fallback || gotTOTP.Exit != 0 {
		t.Fatalf("otp totp: %+v", gotTOTP)
	}
	var otpEnv struct {
		Data struct {
			Code      string `json:"code"`
			Remaining int    `json:"remaining"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(gotTOTP.Stdout), &otpEnv); err != nil || len(otpEnv.Data.Code) != 6 || otpEnv.Data.Remaining <= 0 {
		t.Fatalf("otp totp payload: %s (%v)", gotTOTP.Stdout, err)
	}
	if gotHOTP := wc.call("otp", "app/HOTP", "--json"); !gotHOTP.Fallback {
		t.Fatalf("HOTP должен уходить в fallback: %+v", gotHOTP)
	}

	// 5. history --json совпадает с обычным CLI
	wantHist := secProc(t, "", "history", "app/TOKEN", "--json")
	gotHist := wc.call("history", "app/TOKEN", "--json")
	if gotHist.Fallback || gotHist.Exit != 0 || gotHist.Stdout != wantHist.stdout {
		t.Fatalf("history --json:\ngot  %+v\nwant %q", gotHist, wantHist.stdout)
	}

	// 6. Несуществующий ключ → exit 3
	missing := wc.call("get", "app/NO_SUCH", "--json")
	if missing.Fallback || missing.Exit != 3 || !strings.Contains(missing.Stdout, `"kind": "not_found"`) {
		t.Fatalf("отсутствующий ключ должен давать exit 3: %+v", missing)
	}
	missingHist := wc.call("history", "app/NO_SUCH", "--json")
	if missingHist.Fallback || missingHist.Exit != 3 {
		t.Fatalf("history отсутствующего ключа должен давать exit 3: %+v", missingHist)
	}

	// 7. Инвалидация кэша после внешней записи (set) и удаления (rm)
	if r := secProc(t, "secret-value-v3", "set", "app/TOKEN"); r.code != 0 {
		t.Fatalf("set v3: %+v", r)
	}
	gotGet3 := wc.call("get", "app/TOKEN", "--json")
	if gotGet3.Exit != 0 || !strings.Contains(gotGet3.Stdout, `"value": "secret-value-v3"`) {
		t.Fatalf("кэш не обновился после внешнего set: %+v", gotGet3)
	}
	wantLS3 := secProc(t, "", "ls", "--json")
	if gotLS3 := wc.call("ls", "--json"); gotLS3.Stdout != wantLS3.stdout {
		t.Fatalf("ls --json кэш не обновился после внешнего set")
	}
	if r := secProc(t, "", "rm", "app/TOKEN"); r.code != 0 {
		t.Fatalf("rm: %+v", r)
	}
	if afterRM := wc.call("get", "app/TOKEN", "--json"); afterRM.Exit != 3 {
		t.Fatalf("после внешнего rm ключ должен исчезнуть (exit 3): %+v", afterRM)
	}

	// 8. Fallback на команды записи и неподдерживаемые флаги
	for _, args := range [][]string{
		{"set", "app/X"},
		{"rm", "app/TOTP"},
		{"gen", "app/G"},
		{"get", "app/TOTP", "--once", "--json"},
		{"get", "app/TOTP", "--out", filepath.Join(dir, "x")},
		{"get", "app/TOTP", "--prev", "1", "--json"},
		{"get", "app/TOTP", "--clip"},
		{"get", "app/TOTP", "--fingerprint"},
		{"get", "app/TOTP", "--unknown-flag"},
		{"otp", "app/TOTP", "--clip", "--json"},
	} {
		if r := wc.call(args...); !r.Fallback {
			t.Errorf("ожидался fallback для %v, получено %+v", args, r)
		}
	}

	// 9. Записи аудита от воркера реально попали в audit.jsonl
	entries := audit.ReadTail(50, "app")
	if len(entries) == 0 {
		t.Error("ожидались записи аудита после запросов воркера")
	}
}

func TestWorkerFallbackOnV2AndRekeyReload(t *testing.T) {
	cliEnv(t)
	if r := secProc(t, "val-before-rekey", "set", "app/K"); r.code != 0 {
		t.Fatalf("set: %+v", r)
	}

	wc := startWorker(t)
	if r := wc.call("get", "app/K", "--json"); r.Exit != 0 || !strings.Contains(r.Stdout, "val-before-rekey") {
		t.Fatalf("initial get: %+v", r)
	}

	// Внешняя обратная миграция в SECSTOR2 → inode меняется, воркер переходит в fallback
	if r := secProc(t, "", "migrate", "--to-v2"); r.code != 0 {
		t.Fatalf("migrate --to-v2: %+v", r)
	}
	if r := wc.call("get", "app/K", "--json"); !r.Fallback {
		t.Fatalf("на v2-сторе ожидался fallback: %+v", r)
	}

	// Обратная миграция в SQLite → воркер снова обслуживает запросы
	if r := secProc(t, "", "migrate"); r.code != 0 {
		t.Fatalf("migrate: %+v", r)
	}
	if r := wc.call("get", "app/K", "--json"); r.Fallback || r.Exit != 0 || !strings.Contains(r.Stdout, "val-before-rekey") {
		t.Fatalf("после migrate обратно в v3 воркер должен работать: %+v", r)
	}
}

func TestWorkerRekeyFileBackendReload(t *testing.T) {
	dir := cliEnv(t)
	// Переходим на file-бэкенд ключа, чтобы внешний `sec rekey` обновил ключ на диске.
	// cliEnv уже изолировал SEC_KEYRING_SERVICE от рабочего "sec", так что
	// существующий файл ключа гарантированно выбирает backend=file без касания Keychain.
	t.Setenv("SEC_KEY", "")
	keyPath := filepath.Join(dir, "key")
	if err := os.WriteFile(keyPath, []byte(strings.Repeat("ef", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := secProc(t, "secret-across-rekey", "set", "app/K"); r.code != 0 {
		t.Fatalf("set: %+v", r)
	}
	if r := secProc(t, "", "info", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"backend": "file"`) {
		t.Fatalf("тест должен работать строго на file-бэкенде, а не keyring: %+v", r)
	}

	wc := startWorker(t)
	if r := wc.call("get", "app/K", "--json"); r.Exit != 0 || !strings.Contains(r.Stdout, "secret-across-rekey") {
		t.Fatalf("get до rekey: %+v", r)
	}
	if r := secProc(t, "", "rekey"); r.code != 0 {
		t.Fatalf("rekey: %+v", r)
	}
	if r := wc.call("get", "app/K", "--json"); r.Fallback || r.Exit != 0 || !strings.Contains(r.Stdout, "secret-across-rekey") {
		t.Fatalf("после rekey воркер должен перечитать мастер-ключ и отдать значение: %+v", r)
	}
}

func TestWorkerGetAndOTPRetryResetsFoundAfterDelete(t *testing.T) {
	cliEnv(t)
	if r := secProc(t, "secret-to-delete", "set", "app/K"); r.code != 0 {
		t.Fatalf("set K: %+v", r)
	}
	if r := secProc(t, "JBSWY3DPEHPK3PXP", "set", "app/OTP"); r.code != 0 {
		t.Fatalf("set OTP: %+v", r)
	}

	wc := startWorker(t)
	// Прогреваем кэш каталога воркера.
	if r := wc.call("ls", "--json"); r.Exit != 0 {
		t.Fatalf("ls: %+v", r)
	}
	if r := secProc(t, "", "rm", "app/K"); r.code != 0 {
		t.Fatalf("rm K: %+v", r)
	}
	if r := secProc(t, "", "rm", "app/OTP"); r.code != 0 {
		t.Fatalf("rm OTP: %+v", r)
	}

	checkNotFound := func(name string, r workerWireResp) {
		t.Helper()
		var env struct {
			Error *struct {
				Kind string `json:"kind"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(r.Stdout), &env); err != nil {
			t.Fatalf("%s: не JSON: %v (%+v)", name, err, r)
		}
		if r.Exit != 3 || env.Error == nil || env.Error.Kind != "not_found" {
			t.Fatalf("после удаления %s должен вернуть exit 3 not_found, а не пустое значение: %+v", name, r)
		}
	}
	checkNotFound("get", wc.call("get", "app/K", "--json"))
	checkNotFound("otp", wc.call("otp", "app/OTP", "--json"))
}
