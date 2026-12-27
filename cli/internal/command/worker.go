package command

import (
	"bufio"
	"bytes"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/kaidstor/sec/internal/audit"
	"github.com/kaidstor/sec/internal/store"
	"github.com/kaidstor/sec/internal/totp"
)

type workerRequest struct {
	ID       json.RawMessage `json:"id"`
	Args     []string        `json:"args"`
	Stdin    string          `json:"stdin,omitempty"`
	HasStdin bool            `json:"hasStdin,omitempty"`
	SinceGen uint64          `json:"sinceGen,omitempty"`
	Compact  bool            `json:"compact,omitempty"`
	Caller   string          `json:"caller,omitempty"`
}

type workerResult struct {
	ID        json.RawMessage `json:"id"`
	Exit      int             `json:"exit"`
	Stdout    string          `json:"stdout"`
	Stderr    string          `json:"stderr"`
	Gen       uint64          `json:"gen,omitempty"`
	Unchanged bool            `json:"unchanged,omitempty"`
}

type workerFallback struct {
	ID       json.RawMessage `json:"id"`
	Fallback bool            `json:"fallback"`
}

type workerReply struct {
	exit      int
	stdout    string
	stderr    string
	fallback  bool
	gen       uint64
	unchanged bool
}

type worker struct {
	mu             sync.Mutex
	cache          store.WorkerCache
	caller         string
	lsCacheGen     uint64
	lsCacheOut     string
	lsCacheOutComp string
}

func workerCommand(args []string) int {
	if len(args) > 0 {
		fs := flag.NewFlagSet("__worker", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		var sock string
		var idle time.Duration
		fs.StringVar(&sock, "socket", "", "")
		fs.DurationVar(&idle, "idle", 5*time.Minute, "")
		if err := fs.Parse(args); err == nil && sock != "" {
			return runWorkerSocket(sock, idle)
		}
	}
	return runWorker(os.Stdin, realStdout)
}

func runWorker(in io.Reader, out io.Writer) int {
	w := &worker{caller: audit.Caller()}
	defer w.cache.Close()

	br := bufio.NewReaderSize(in, 64*1024)
	bw := bufio.NewWriterSize(out, 64*1024)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)

	for {
		line, rerr := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var req workerRequest
			if uerr := json.Unmarshal(trimmed, &req); uerr != nil {
				_ = enc.Encode(workerFallback{ID: json.RawMessage("null"), Fallback: true})
				_ = bw.Flush()
			} else {
				id := req.ID
				if len(id) == 0 {
					id = json.RawMessage("null")
				}
				rep := w.handle(req)
				if rep.fallback {
					_ = enc.Encode(workerFallback{ID: id, Fallback: true})
				} else {
					_ = enc.Encode(workerResult{
						ID:        id,
						Exit:      rep.exit,
						Stdout:    rep.stdout,
						Stderr:    rep.stderr,
						Gen:       rep.gen,
						Unchanged: rep.unchanged,
					})
				}
				if err := bw.Flush(); err != nil {
					return 0
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	return 0
}

func (w *worker) callerFor(req workerRequest) string {
	if req.Caller != "" {
		return req.Caller
	}
	return w.caller
}

func (w *worker) handle(req workerRequest) workerReply {
	w.mu.Lock()
	defer w.mu.Unlock()

	asJSON, rest := splitGlobalFlags(req.Args)
	if len(rest) == 0 {
		return workerReply{fallback: true}
	}
	for _, a := range rest {
		if a == "-h" || a == "--help" {
			return workerReply{fallback: true}
		}
	}
	cmd := rest[0]
	if c, ok := commandAliases[cmd]; ok {
		cmd = c
	}
	switch cmd {
	case "version":
		return w.handleVersion(rest[1:], asJSON, req.Compact)
	case "ls":
		return w.handleLS(rest[1:], asJSON, req.SinceGen, req.Compact)
	case "get":
		return w.handleGet(rest[1:], asJSON, req.Compact, w.callerFor(req))
	case "otp":
		return w.handleOTP(rest[1:], asJSON, req.Compact, w.callerFor(req))
	case "history":
		return w.handleHistory(rest[1:], asJSON, req.Compact)
	case "set":
		return w.handleSet(rest[1:], req.Stdin, req.HasStdin, asJSON, req.Compact, w.callerFor(req))
	case "gen":
		return w.handleGen(rest[1:], asJSON, req.Compact, w.callerFor(req))
	case "meta":
		return w.handleMeta(rest[1:], asJSON, req.Compact, w.callerFor(req))
	case "rm":
		return w.handleRM(rest[1:], asJSON, req.Compact, w.callerFor(req))
	case "undo":
		return w.handleUndoRedo(rest[1:], true, asJSON, req.Compact, w.callerFor(req))
	case "redo":
		return w.handleUndoRedo(rest[1:], false, asJSON, req.Compact, w.callerFor(req))
	default:
		return workerReply{fallback: true}
	}
}

func workerEnvelope(cmd string, exit int, data any, f *failure, compact bool, warns ...string) string {
	env := envelope{V: schemaVersion, Command: cmd, Exit: exit, Data: data, Warning: warns, Error: f}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if !compact {
		enc.SetIndent("", "  ")
	}
	enc.SetEscapeHTML(false)
	_ = enc.Encode(env)
	return buf.String()
}

func workerError(cmd string, exit int, kind, msg string, asJSON, compact bool) workerReply {
	if asJSON {
		return workerReply{
			exit:   exit,
			stdout: workerEnvelope(cmd, exit, nil, &failure{Kind: kind, Message: msg}, compact),
		}
	}
	return workerReply{
		exit:   exit,
		stderr: "sec: " + msg + "\n",
	}
}

func parseWorkerRef(ref string) (proj, key string, ok bool) {
	service, key, hasSlash := strings.Cut(ref, "/")
	if !hasSlash {
		service, key = "", ref
	}
	base, profile, explicit := splitProfile(service)
	if base == "" {
		if explicit {
			return "", "", false
		}
		base = cwdProject()
	}
	if !projRe.MatchString(base) {
		return "", "", false
	}
	if !explicit {
		profile = secDefaultProfile(base)
	}
	if profile != "" && !profileRe.MatchString(profile) {
		return "", "", false
	}
	if !keyRe.MatchString(key) {
		return "", "", false
	}
	return store.ProjKey(base, profile), key, true
}

func (w *worker) handleVersion(args []string, asJSON, compact bool) workerReply {
	if len(args) != 0 {
		return workerReply{fallback: true}
	}
	if asJSON {
		data := map[string]string{
			"version": version, "commit": commit, "date": date,
			"os": runtime.GOOS, "arch": runtime.GOARCH,
		}
		return workerReply{exit: 0, stdout: workerEnvelope("version", 0, data, nil, compact)}
	}
	return workerReply{exit: 0, stdout: versionString() + "\n"}
}

func (w *worker) handleLS(args []string, asJSON bool, sinceGen uint64, compact bool) workerReply {
	if !asJSON {
		return workerReply{fallback: true}
	}
	service, rest := splitArgs(args)
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var long bool
	var filter string
	fs.BoolVar(&long, "l", false, "")
	fs.StringVar(&filter, "filter", "", "")
	fs.StringVar(&filter, "f", "", "")
	if err := fs.Parse(rest); err != nil {
		return workerReply{fallback: true}
	}
	if service == "" {
		if fs.NArg() > 1 {
			return workerReply{fallback: true}
		}
		service = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return workerReply{fallback: true}
	}
	service, profile, explicitProf := splitProfile(service)
	if profile != "" && !profileRe.MatchString(profile) {
		return workerReply{fallback: true}
	}

	cacheable := service == "" && !explicitProf && filter == ""
	var (
		out       string
		outGen    uint64
		unchanged bool
	)
	err := w.cache.WithSnapshot(func(st *store.Store, key []byte, gen uint64) error {
		outGen = gen
		if cacheable && sinceGen != 0 && sinceGen == gen {
			unchanged = true
			return nil
		}
		if cacheable && w.lsCacheGen == gen {
			if compact && w.lsCacheOutComp != "" {
				out = w.lsCacheOutComp
				return nil
			}
			if !compact && w.lsCacheOut != "" {
				out = w.lsCacheOut
				return nil
			}
		}
		data := buildLSJSON(st, key, service, profile, explicitProf, filter)
		out = workerEnvelope("ls", 0, data, nil, compact)
		if cacheable {
			if w.lsCacheGen != gen {
				w.lsCacheGen = gen
				w.lsCacheOut = ""
				w.lsCacheOutComp = ""
			}
			if compact {
				w.lsCacheOutComp = out
			} else {
				w.lsCacheOut = out
			}
		}
		return nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError("ls", 2, kindStore, err.Error(), true, compact)
	}
	if unchanged {
		return workerReply{exit: 0, gen: outGen, unchanged: true}
	}
	return workerReply{exit: 0, stdout: out, gen: outGen}
}

func (w *worker) handleGet(args []string, asJSON, compact bool, caller string) workerReply {
	ref, rest := splitArgs(args)
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var peek, fp, clip bool
	var prevN int
	fs.BoolVar(&peek, "peek", false, "")
	fs.BoolVar(&fp, "fingerprint", false, "")
	fs.BoolVar(&clip, "clip", false, "")
	fs.IntVar(&prevN, "prev", 0, "")
	if err := fs.Parse(rest); err != nil {
		return workerReply{fallback: true}
	}
	if ref == "" {
		if fs.NArg() != 1 {
			return workerReply{fallback: true}
		}
		ref = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return workerReply{fallback: true}
	}
	if prevN < 0 {
		return workerReply{fallback: true}
	}
	proj, key, ok := parseWorkerRef(ref)
	if !ok {
		return workerReply{fallback: true}
	}

	var (
		val       string
		enc       string
		fpVal     string
		found     bool
		brokenRef string
		histLen   int
		prevBad   bool
	)
	err := w.cache.WithSnapshot(func(st *store.Store, mkey []byte, _ uint64) error {
		found, brokenRef, val, enc, fpVal, histLen, prevBad = false, "", "", "", "", 0, false
		sec, org, source, has := st.Lookup(proj, key)
		if !has {
			if org == store.OriginRef {
				brokenRef = source
			}
			return nil
		}
		ver := store.Version{Val: sec.Val, Enc: sec.Enc, UpdatedAt: sec.UpdatedAt}
		if prevN > 0 {
			histLen = len(sec.History)
			if prevN > histLen {
				prevBad = true
				return nil
			}
			ver = sec.History[prevN-1]
		}
		if fp {
			found = true
			fpVal = ver.Val.Fingerprint(mkey)
			return nil
		}
		v, lerr := ver.Val.Load()
		if lerr != nil {
			return lerr
		}
		found = true
		enc = ver.Enc
		val = v
		return nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError("get", 2, kindStore, err.Error(), asJSON, compact)
	}
	if prevBad {
		return workerError("get", 2, kindConflict,
			fmt.Sprintf("у %s/%s в истории только %d значений (sec history %s)", proj, key, histLen, ref), asJSON, compact)
	}
	if !found {
		if brokenRef != "" {
			return workerError("get", 2, kindConflict,
				fmt.Sprintf("%s/%s ссылается на %s, но значения по цепочке нет (родитель удалён?)", proj, key, brokenRef), asJSON, compact)
		}
		return workerError("get", 3, kindNotFound,
			fmt.Sprintf("нет %s/%s (смотри: sec ls %s)", proj, key, proj), asJSON, compact)
	}

	if fp {
		audit.RecordWithCaller("get", proj+"/"+key, "отпечаток", caller)
		if asJSON {
			return workerReply{
				exit:   0,
				stdout: workerEnvelope("get", 0, getData(proj, key, prevN, map[string]any{"fingerprint": fpVal}), nil, compact),
			}
		}
		return workerReply{exit: 0, stdout: fpVal + "\n"}
	}

	isBin := enc == store.EncB64
	if peek {
		audit.RecordWithCaller("get", proj+"/"+key, "маска", caller)
		if isBin {
			raw, _ := base64.StdEncoding.DecodeString(val)
			if asJSON {
				data := getData(proj, key, prevN, map[string]any{"mask": store.MaskValue(val), "binary": true, "bytes": len(raw)})
				return workerReply{exit: 0, stdout: workerEnvelope("get", 0, data, nil, compact)}
			}
			return workerReply{exit: 0, stdout: fmt.Sprintf("%s (бинарный файл, %d байт — sec get %s --out <файл>)\n", store.MaskValue(val), len(raw), ref)}
		}
		chars := len([]rune(val))
		if asJSON {
			data := getData(proj, key, prevN, map[string]any{"mask": store.MaskValue(val), "chars": chars})
			return workerReply{exit: 0, stdout: workerEnvelope("get", 0, data, nil, compact)}
		}
		return workerReply{exit: 0, stdout: fmt.Sprintf("%s (%d символов)\n", store.MaskValue(val), chars)}
	}

	if isBin {
		return workerError("get", 2, kindUsage,
			fmt.Sprintf("%s/%s — бинарный (файловый) секрет, сырые байты в терминал не печатаются: sec get %s --out <файл>", proj, key, ref), asJSON, compact)
	}

	detail := "показано"
	if prevN > 0 {
		detail = fmt.Sprintf("показано prev=%d", prevN)
	}
	if clip {
		if err := getClipboardWrite(val); err != nil {
			return workerError("get", 2, kindIO, fmt.Sprintf("буфер обмена: %v", err), asJSON, compact)
		}
		audit.RecordWithCaller("get", proj+"/"+key, strings.Replace(detail, "показано", "в буфер", 1), caller)
		if asJSON {
			return workerReply{
				exit:   0,
				stdout: workerEnvelope("get", 0, getData(proj, key, prevN, map[string]any{"clipboard": true}), nil, compact),
			}
		}
		return workerReply{exit: 0, stdout: "скопировано в буфер обмена (значение не показано)\n"}
	}

	audit.RecordWithCaller("get", proj+"/"+key, detail, caller)
	if asJSON {
		return workerReply{
			exit:   0,
			stdout: workerEnvelope("get", 0, getData(proj, key, prevN, map[string]any{"value": val}), nil, compact),
		}
	}
	return workerReply{exit: 0, stdout: val + "\n"}
}

func (w *worker) handleOTP(args []string, asJSON, compact bool, caller string) workerReply {
	ref, rest := splitArgs(args)
	fs := flag.NewFlagSet("otp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var clip bool
	fs.BoolVar(&clip, "clip", false, "")
	if err := fs.Parse(rest); err != nil {
		return workerReply{fallback: true}
	}
	if ref == "" {
		if fs.NArg() != 1 {
			return workerReply{fallback: true}
		}
		ref = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return workerReply{fallback: true}
	}
	proj, key, ok := parseWorkerRef(ref)
	if !ok {
		return workerReply{fallback: true}
	}

	var seed string
	var found bool
	err := w.cache.WithSnapshot(func(st *store.Store, _ []byte, _ uint64) error {
		found, seed = false, ""
		sec, _, _, has := st.Lookup(proj, key)
		if !has {
			return nil
		}
		v, lerr := sec.Val.Load()
		if lerr != nil {
			return lerr
		}
		found = true
		seed = v
		return nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError("otp", 2, kindStore, err.Error(), asJSON, compact)
	}
	if !found {
		return workerError("otp", 3, kindNotFound, fmt.Sprintf("нет %s/%s", proj, key), asJSON, compact)
	}
	if totp.IsHOTP(seed) {
		return workerReply{fallback: true}
	}
	code, remain, err := totp.Code(seed, time.Now())
	if err != nil {
		return workerError("otp", 2, kindUsage, fmt.Sprintf("%s/%s: %v", proj, key, err), asJSON, compact)
	}
	audit.RecordWithCaller("otp", proj+"/"+key, "", caller)
	if clip {
		if err := clipboardWrite(code); err != nil {
			return workerError("otp", 2, kindIO, fmt.Sprintf("буфер обмена: %v", err), asJSON, compact)
		}
		if asJSON {
			return workerReply{
				exit:   0,
				stdout: workerEnvelope("otp", 0, map[string]any{"ref": proj + "/" + key, "clipboard": true, "remaining": remain}, nil, compact),
			}
		}
		return workerReply{exit: 0, stdout: fmt.Sprintf("код в буфере обмена (действителен ещё %d с)\n", remain)}
	}
	if asJSON {
		return workerReply{
			exit:   0,
			stdout: workerEnvelope("otp", 0, map[string]any{"ref": proj + "/" + key, "code": code, "remaining": remain}, nil, compact),
		}
	}
	return workerReply{exit: 0, stdout: fmt.Sprintf("%s  (действителен ещё %d с)\n", code, remain)}
}

func (w *worker) handleHistory(args []string, asJSON, compact bool) workerReply {
	if !asJSON {
		return workerReply{fallback: true}
	}
	ref, rest := splitArgs(args)
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(rest); err != nil {
		return workerReply{fallback: true}
	}
	if ref == "" {
		if fs.NArg() != 1 {
			return workerReply{fallback: true}
		}
		ref = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return workerReply{fallback: true}
	}
	proj, key, ok := parseWorkerRef(ref)
	if !ok {
		return workerReply{fallback: true}
	}

	type verOut struct {
		Pos         int    `json:"pos"`
		Fingerprint string `json:"fingerprint"`
		Chars       int    `json:"chars"`
		UpdatedAt   string `json:"updatedAt"`
	}
	var out []verOut
	var found bool
	err := w.cache.WithSnapshot(func(st *store.Store, mkey []byte, _ uint64) error {
		found, out = false, nil
		sec, _, _, has := st.Lookup(proj, key)
		if !has {
			return nil
		}
		found = true
		out = make([]verOut, 0, 1+len(sec.History)+len(sec.RedoStack))
		for i := len(sec.RedoStack) - 1; i >= 0; i-- {
			v := sec.RedoStack[i]
			out = append(out, verOut{i + 1, v.Val.Fingerprint(mkey), v.Val.Chars(), v.UpdatedAt})
		}
		out = append(out, verOut{0, sec.Val.Fingerprint(mkey), sec.Val.Chars(), sec.UpdatedAt})
		for i, v := range sec.History {
			out = append(out, verOut{-(i + 1), v.Val.Fingerprint(mkey), v.Val.Chars(), v.UpdatedAt})
		}
		return nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError("history", 2, kindStore, err.Error(), true, compact)
	}
	if !found {
		return workerError("history", 3, kindNotFound, fmt.Sprintf("нет %s/%s", proj, key), true, compact)
	}
	return workerReply{
		exit:   0,
		stdout: workerEnvelope("history", 0, out, nil, compact),
	}
}

func formatWorkerWarnings(warns []string) string {
	if len(warns) == 0 {
		return ""
	}
	var b strings.Builder
	for _, w := range warns {
		b.WriteString("sec: ")
		b.WriteString(w)
		b.WriteByte('\n')
	}
	return b.String()
}

func (w *worker) handleSet(args []string, stdin string, hasStdin, asJSON, compact bool, caller string) workerReply {
	ref, rest := splitArgs(args)
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var fromStdin, override bool
	var note, kind string
	fs.BoolVar(&fromStdin, "stdin", false, "")
	fs.BoolVar(&override, "override", false, "")
	fs.StringVar(&note, "note", "", "")
	fs.StringVar(&kind, "kind", "", "")
	if err := fs.Parse(rest); err != nil {
		return workerReply{fallback: true}
	}
	if !fromStdin && !hasStdin {
		return workerReply{fallback: true}
	}
	if ref == "" {
		if fs.NArg() != 1 {
			return workerReply{fallback: true}
		}
		ref = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return workerReply{fallback: true}
	}
	proj, key, ok := parseWorkerRef(ref)
	if !ok {
		return workerReply{fallback: true}
	}
	val := strings.TrimRight(stdin, "\r\n")
	if val == "" {
		return workerError("set", 2, kindUsage, "пустое значение, ничего не сохранено", asJSON, compact)
	}

	var (
		existed  bool
		blockMsg string
		hints    []string
	)
	err := w.cache.WithWrite(func(st *store.Store, mkey []byte) (bool, error) {
		if !override {
			if msg := editBlock(st, proj, key); msg != "" {
				blockMsg = msg
				return false, nil
			}
		}
		keys := st.Project(proj)
		if override {
			if cur, ok := keys[key]; ok && cur.Ref != "" {
				delete(keys, key)
			}
		}
		existed = store.PutEnc(keys, key, val, "")
		applyMetaFlags(keys, key, note, kind)
		clearFileMeta(keys, key)
		hints = dupeHints(st, mkey, proj, []string{key})
		return true, nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError("set", 2, kindStore, err.Error(), asJSON, compact)
	}
	if blockMsg != "" {
		return workerError("set", 2, kindConflict, blockMsg, asJSON, compact)
	}

	audit.RecordWithCaller("set", proj+"/"+key, "stdin", caller)
	verb := "сохранён"
	if existed {
		verb = "обновлён (прежнее значение в истории — sec undo вернёт)"
	}
	if asJSON {
		data := map[string]any{"ref": proj + "/" + key, "updated": existed, "chars": len(val)}
		return workerReply{exit: 0, stdout: workerEnvelope("set", 0, data, nil, compact, hints...)}
	}
	return workerReply{
		exit:   0,
		stdout: fmt.Sprintf("%s/%s %s (%d символов, значение скрыто)\n", proj, key, verb, len(val)),
		stderr: formatWorkerWarnings(hints),
	}
}

func (w *worker) handleGen(args []string, asJSON, compact bool, caller string) workerReply {
	ref, rest := splitArgs(args)
	fs := flag.NewFlagSet("gen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var length int
	var symbols, clip, override bool
	var note, kind string
	fs.IntVar(&length, "len", 32, "")
	fs.BoolVar(&symbols, "symbols", false, "")
	fs.BoolVar(&clip, "clip", false, "")
	fs.BoolVar(&override, "override", false, "")
	fs.StringVar(&note, "note", "", "")
	fs.StringVar(&kind, "kind", "", "")
	if err := fs.Parse(rest); err != nil {
		return workerReply{fallback: true}
	}
	if ref == "" {
		if fs.NArg() != 1 {
			return workerReply{fallback: true}
		}
		ref = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return workerReply{fallback: true}
	}
	proj, key, ok := parseWorkerRef(ref)
	if !ok {
		return workerReply{fallback: true}
	}
	if length < 8 || length > 1024 {
		return workerError("gen", 2, kindUsage, "--len: от 8 до 1024", asJSON, compact)
	}

	charset := genAlnum
	if symbols {
		charset += genSymbols
	}
	val := make([]byte, length)
	for i := range val {
		n, err := crand.Int(crand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return workerError("gen", 2, kindIO, fmt.Sprintf("rand: %v", err), asJSON, compact)
		}
		val[i] = charset[n.Int64()]
	}
	valStr := string(val)

	var (
		existed  bool
		blockMsg string
		hints    []string
	)
	err := w.cache.WithWrite(func(st *store.Store, mkey []byte) (bool, error) {
		if !override {
			if msg := editBlock(st, proj, key); msg != "" {
				blockMsg = msg
				return false, nil
			}
		}
		keys := st.Project(proj)
		if override {
			if cur, ok := keys[key]; ok && cur.Ref != "" {
				delete(keys, key)
			}
		}
		existed = store.Put(keys, key, valStr)
		applyMetaFlags(keys, key, note, kind)
		clearFileMeta(keys, key)
		hints = dupeHints(st, mkey, proj, []string{key})
		return true, nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError("gen", 2, kindStore, err.Error(), asJSON, compact)
	}
	if blockMsg != "" {
		return workerError("gen", 2, kindConflict, blockMsg, asJSON, compact)
	}

	audit.RecordWithCaller("gen", proj+"/"+key, fmt.Sprintf("len=%d", length), caller)
	verb := "сгенерирован и сохранён"
	if existed {
		verb = "перегенерирован (прежнее значение в истории — sec undo вернёт)"
	}
	var outBuf strings.Builder
	fmt.Fprintf(&outBuf, "%s/%s %s (%d символов, значение скрыто)\n", proj, key, verb, length)
	if clip {
		if cerr := clipboardWrite(valStr); cerr != nil {
			return workerError("gen", 2, kindIO, fmt.Sprintf("буфер обмена: %v", cerr), asJSON, compact)
		}
		outBuf.WriteString("значение в буфере обмена — вставь куда нужно\n")
	}
	if asJSON {
		data := map[string]any{"ref": proj + "/" + key, "updated": existed, "chars": length, "clipboard": clip}
		return workerReply{exit: 0, stdout: workerEnvelope("gen", 0, data, nil, compact, hints...)}
	}
	return workerReply{exit: 0, stdout: outBuf.String(), stderr: formatWorkerWarnings(hints)}
}

func (w *worker) handleMeta(args []string, asJSON, compact bool, caller string) workerReply {
	ref, rest := splitArgs(args)
	fs := flag.NewFlagSet("meta", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var note, kind, rotateURL, rotateEvery, expires string
	var clear bool
	fs.StringVar(&note, "note", "", "")
	fs.StringVar(&kind, "kind", "", "")
	fs.StringVar(&rotateURL, "rotate-url", "", "")
	fs.StringVar(&rotateEvery, "rotate-every", "", "")
	fs.StringVar(&expires, "expires", "", "")
	fs.BoolVar(&clear, "clear", false, "")
	if err := fs.Parse(rest); err != nil {
		return workerReply{fallback: true}
	}
	if ref == "" {
		if fs.NArg() != 1 {
			return workerReply{fallback: true}
		}
		ref = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return workerReply{fallback: true}
	}
	proj, key, ok := parseWorkerRef(ref)
	if !ok {
		return workerReply{fallback: true}
	}

	setf := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setf[f.Name] = true })
	mutating := clear || setf["note"] || setf["kind"] || setf["rotate-url"] || setf["rotate-every"] || setf["expires"]
	if !mutating {
		return workerReply{fallback: true}
	}

	if setf["rotate-every"] && rotateEvery != "" {
		if _, err := parseHumanDuration(rotateEvery); err != nil {
			return workerError("meta", 2, kindUsage, fmt.Sprintf("--rotate-every: %v", err), asJSON, compact)
		}
	}
	var resolvedExpires string
	if setf["expires"] && expires != "" {
		v, err := resolveExpiresAt(expires)
		if err != nil {
			return workerError("meta", 2, kindUsage, fmt.Sprintf("--expires: %v", err), asJSON, compact)
		}
		resolvedExpires = v
	}

	var (
		notFound    bool
		conflictMsg string
		savedMeta   *store.Meta
	)
	err := w.cache.WithWrite(func(st *store.Store, _ []byte) (bool, error) {
		sec, has := st.Projects[proj][key]
		if !has {
			if _, org, source, found := st.Lookup(proj, key); found && org == store.OriginExtend {
				conflictMsg = fmt.Sprintf("%s/%s наследуется из %s — правь метаданные в родителе: sec meta %s",
					proj, key, source, st.DisplayRef(source))
				return false, nil
			}
			notFound = true
			return false, nil
		}
		if clear {
			sec.Meta = nil
		} else {
			m := store.Meta{}
			if sec.Meta != nil {
				m = *sec.Meta
			}
			if setf["note"] {
				m.Note = note
			}
			if setf["kind"] {
				m.Kind = kind
			}
			if setf["rotate-url"] {
				m.RotateURL = rotateURL
			}
			if setf["rotate-every"] {
				m.RotateEvery = rotateEvery
			}
			if setf["expires"] {
				m.ExpiresAt = resolvedExpires
			}
			if m == (store.Meta{}) {
				sec.Meta = nil
			} else {
				sec.Meta = &m
			}
		}
		st.Projects[proj][key] = sec
		savedMeta = sec.Meta
		return true, nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError("meta", 2, kindStore, err.Error(), asJSON, compact)
	}
	if conflictMsg != "" {
		return workerError("meta", 2, kindConflict, conflictMsg, asJSON, compact)
	}
	if notFound {
		return workerError("meta", 3, kindNotFound, fmt.Sprintf("нет %s/%s", proj, key), asJSON, compact)
	}

	audit.RecordWithCaller("meta", proj+"/"+key, "", caller)
	if asJSON {
		data := map[string]any{"ref": proj + "/" + key, "meta": savedMeta}
		return workerReply{exit: 0, stdout: workerEnvelope("meta", 0, data, nil, compact)}
	}
	return workerReply{exit: 0, stdout: fmt.Sprintf("метаданные %s/%s обновлены\n", proj, key)}
}

func (w *worker) handleRM(args []string, asJSON, compact bool, caller string) workerReply {
	ref, rest := splitArgs(args)
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var all bool
	fs.BoolVar(&all, "all", false, "")
	if err := fs.Parse(rest); err != nil {
		return workerReply{fallback: true}
	}
	if all {
		return workerReply{fallback: true}
	}
	if ref == "" {
		if fs.NArg() != 1 {
			return workerReply{fallback: true}
		}
		ref = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return workerReply{fallback: true}
	}
	proj, key, ok := parseWorkerRef(ref)
	if !ok {
		return workerReply{fallback: true}
	}

	var (
		notFound bool
		warns    []string
	)
	err := w.cache.WithWrite(func(st *store.Store, _ []byte) (bool, error) {
		if _, has := st.Projects[proj][key]; !has {
			notFound = true
			return false, nil
		}
		if refs := st.Referrers(proj + "/" + key); len(refs) > 0 {
			warns = append(warns, fmt.Sprintf("ВНИМАНИЕ: на %s/%s ссылаются %s — после удаления ссылки станут битыми (перецелить: sec link …; отвязать: sec unlink …)",
				proj, key, strings.Join(refs, ", ")))
		}
		delete(st.Projects[proj], key)
		st.Prune(proj)
		return true, nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError("rm", 2, kindStore, err.Error(), asJSON, compact)
	}
	if notFound {
		return workerError("rm", 3, kindNotFound, fmt.Sprintf("нет %s/%s", proj, key), asJSON, compact)
	}

	audit.RecordWithCaller("rm", proj+"/"+key, "", caller)
	if asJSON {
		return workerReply{exit: 0, stdout: workerEnvelope("rm", 0, map[string]any{"ref": proj + "/" + key}, nil, compact, warns...)}
	}
	return workerReply{
		exit:   0,
		stdout: fmt.Sprintf("удалён %s/%s\n", proj, key),
		stderr: formatWorkerWarnings(warns),
	}
}

func (w *worker) handleUndoRedo(args []string, isUndo, asJSON, compact bool, caller string) workerReply {
	cmd := "redo"
	if isUndo {
		cmd = "undo"
	}
	ref, rest := splitArgs(args)
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(rest); err != nil {
		return workerReply{fallback: true}
	}
	if ref == "" {
		if fs.NArg() != 1 {
			return workerReply{fallback: true}
		}
		ref = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return workerReply{fallback: true}
	}
	proj, key, ok := parseWorkerRef(ref)
	if !ok {
		return workerReply{fallback: true}
	}

	var (
		notFound    bool
		conflictMsg string
		next        store.Secret
	)
	err := w.cache.WithWrite(func(st *store.Store, _ []byte) (bool, error) {
		if msg := editBlock(st, proj, key); msg != "" {
			conflictMsg = msg
			return false, nil
		}
		cur, has := st.Projects[proj][key]
		if !has {
			notFound = true
			return false, nil
		}
		var okStep bool
		if isUndo {
			next, okStep = cur.Undo()
			if !okStep {
				conflictMsg = fmt.Sprintf("у %s/%s нет более старых версий (sec history %s)", proj, key, ref)
				return false, nil
			}
		} else {
			next, okStep = cur.Redo()
			if !okStep {
				conflictMsg = fmt.Sprintf("у %s/%s нет отменённых значений впереди (redo нечего возвращать)", proj, key)
				return false, nil
			}
		}
		st.Projects[proj][key] = next
		return true, nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError(cmd, 2, kindStore, err.Error(), asJSON, compact)
	}
	if conflictMsg != "" {
		return workerError(cmd, 2, kindConflict, conflictMsg, asJSON, compact)
	}
	if notFound {
		return workerError(cmd, 3, kindNotFound, fmt.Sprintf("нет %s/%s", proj, key), asJSON, compact)
	}

	audit.RecordWithCaller(cmd, proj+"/"+key, "", caller)
	if asJSON {
		data := map[string]any{
			"ref": proj + "/" + key, "updatedAt": next.UpdatedAt,
			"chars": next.Val.Chars(), "older": len(next.History), "ahead": len(next.RedoStack),
		}
		return workerReply{exit: 0, stdout: workerEnvelope(cmd, 0, data, nil, compact)}
	}
	if isUndo {
		return workerReply{
			exit: 0,
			stdout: fmt.Sprintf("%s/%s ← версия от %s (%d символов); ещё старше: %d, вернуть вперёд: sec redo\n",
				proj, key, fmtTime(next.UpdatedAt), next.Val.Chars(), len(next.History)),
		}
	}
	return workerReply{
		exit: 0,
		stdout: fmt.Sprintf("%s/%s → версия от %s (%d символов); ещё впереди: %d\n",
			proj, key, fmtTime(next.UpdatedAt), next.Val.Chars(), len(next.RedoStack)),
	}
}
