package command

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/kaidstor/sec/internal/audit"
	"github.com/kaidstor/sec/internal/store"
	"github.com/kaidstor/sec/internal/totp"
)

type workerRequest struct {
	ID   json.RawMessage `json:"id"`
	Args []string        `json:"args"`
}

type workerResult struct {
	ID     json.RawMessage `json:"id"`
	Exit   int             `json:"exit"`
	Stdout string          `json:"stdout"`
	Stderr string          `json:"stderr"`
}

type workerFallback struct {
	ID       json.RawMessage `json:"id"`
	Fallback bool            `json:"fallback"`
}

type workerReply struct {
	exit     int
	stdout   string
	stderr   string
	fallback bool
}

type worker struct {
	cache      store.WorkerCache
	caller     string
	lsCacheGen uint64
	lsCacheOut string
}

func workerCommand(_ []string) int {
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
				rep := w.handle(req.Args)
				if rep.fallback {
					_ = enc.Encode(workerFallback{ID: id, Fallback: true})
				} else {
					_ = enc.Encode(workerResult{ID: id, Exit: rep.exit, Stdout: rep.stdout, Stderr: rep.stderr})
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

func (w *worker) handle(args []string) workerReply {
	asJSON, rest := splitGlobalFlags(args)
	if len(rest) == 0 {
		return workerReply{fallback: true}
	}
	cmd := rest[0]
	if c, ok := commandAliases[cmd]; ok {
		cmd = c
	}
	switch cmd {
	case "ls":
		return w.handleLS(rest[1:], asJSON)
	case "get":
		return w.handleGet(rest[1:], asJSON)
	case "otp":
		return w.handleOTP(rest[1:], asJSON)
	case "history":
		return w.handleHistory(rest[1:], asJSON)
	default:
		return workerReply{fallback: true}
	}
}

func workerEnvelope(cmd string, exit int, data any, f *failure) string {
	env := envelope{V: schemaVersion, Command: cmd, Exit: exit, Data: data, Error: f}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(env)
	return buf.String()
}

func workerError(cmd string, exit int, kind, msg string, asJSON bool) workerReply {
	if asJSON {
		return workerReply{
			exit:   exit,
			stdout: workerEnvelope(cmd, exit, nil, &failure{Kind: kind, Message: msg}),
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

func (w *worker) handleLS(args []string, asJSON bool) workerReply {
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
	var out string
	err := w.cache.WithSnapshot(func(st *store.Store, key []byte, gen uint64) error {
		if cacheable && w.lsCacheGen == gen && w.lsCacheOut != "" {
			out = w.lsCacheOut
			return nil
		}
		data := buildLSJSON(st, key, service, profile, explicitProf, filter)
		out = workerEnvelope("ls", 0, data, nil)
		if cacheable {
			w.lsCacheGen = gen
			w.lsCacheOut = out
		}
		return nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError("ls", 2, kindStore, err.Error(), true)
	}
	return workerReply{exit: 0, stdout: out}
}

func (w *worker) handleGet(args []string, asJSON bool) workerReply {
	ref, rest := splitArgs(args)
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var peek bool
	fs.BoolVar(&peek, "peek", false, "")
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
	if !asJSON && !peek {
		return workerReply{fallback: true}
	}
	proj, key, ok := parseWorkerRef(ref)
	if !ok {
		return workerReply{fallback: true}
	}

	var (
		val       string
		enc       string
		found     bool
		brokenRef string
	)
	err := w.cache.WithSnapshot(func(st *store.Store, _ []byte, _ uint64) error {
		found, brokenRef, val, enc = false, "", "", ""
		sec, org, source, has := st.Lookup(proj, key)
		if !has {
			if org == store.OriginRef {
				brokenRef = source
			}
			return nil
		}
		v, lerr := sec.Val.Load()
		if lerr != nil {
			return lerr
		}
		found = true
		enc = sec.Enc
		val = v
		return nil
	})
	if errors.Is(err, store.ErrWorkerFallback) {
		return workerReply{fallback: true}
	}
	if err != nil {
		return workerError("get", 2, kindStore, err.Error(), asJSON)
	}
	if !found {
		if brokenRef != "" {
			return workerError("get", 2, kindConflict,
				fmt.Sprintf("%s/%s ссылается на %s, но значения по цепочке нет (родитель удалён?)", proj, key, brokenRef), asJSON)
		}
		return workerError("get", 3, kindNotFound,
			fmt.Sprintf("нет %s/%s (смотри: sec ls %s)", proj, key, proj), asJSON)
	}

	isBin := enc == store.EncB64
	if peek {
		audit.RecordWithCaller("get", proj+"/"+key, "маска", w.caller)
		if isBin {
			raw, _ := base64.StdEncoding.DecodeString(val)
			if asJSON {
				data := getData(proj, key, 0, map[string]any{"mask": store.MaskValue(val), "binary": true, "bytes": len(raw)})
				return workerReply{exit: 0, stdout: workerEnvelope("get", 0, data, nil)}
			}
			return workerReply{exit: 0, stdout: fmt.Sprintf("%s (бинарный файл, %d байт — sec get %s --out <файл>)\n", store.MaskValue(val), len(raw), ref)}
		}
		chars := len([]rune(val))
		if asJSON {
			data := getData(proj, key, 0, map[string]any{"mask": store.MaskValue(val), "chars": chars})
			return workerReply{exit: 0, stdout: workerEnvelope("get", 0, data, nil)}
		}
		return workerReply{exit: 0, stdout: fmt.Sprintf("%s (%d символов)\n", store.MaskValue(val), chars)}
	}

	if isBin {
		return workerError("get", 2, kindUsage,
			fmt.Sprintf("%s/%s — бинарный (файловый) секрет, сырые байты в терминал не печатаются: sec get %s --out <файл>", proj, key, ref), asJSON)
	}
	audit.RecordWithCaller("get", proj+"/"+key, "показано", w.caller)
	return workerReply{
		exit:   0,
		stdout: workerEnvelope("get", 0, getData(proj, key, 0, map[string]any{"value": val}), nil),
	}
}

func (w *worker) handleOTP(args []string, asJSON bool) workerReply {
	if !asJSON {
		return workerReply{fallback: true}
	}
	ref, rest := splitArgs(args)
	fs := flag.NewFlagSet("otp", flag.ContinueOnError)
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
		return workerError("otp", 2, kindStore, err.Error(), true)
	}
	if !found {
		return workerError("otp", 3, kindNotFound, fmt.Sprintf("нет %s/%s", proj, key), true)
	}
	if totp.IsHOTP(seed) {
		return workerReply{fallback: true}
	}
	code, remain, err := totp.Code(seed, time.Now())
	if err != nil {
		return workerError("otp", 2, kindUsage, fmt.Sprintf("%s/%s: %v", proj, key, err), true)
	}
	audit.RecordWithCaller("otp", proj+"/"+key, "", w.caller)
	return workerReply{
		exit:   0,
		stdout: workerEnvelope("otp", 0, map[string]any{"ref": proj + "/" + key, "code": code, "remaining": remain}, nil),
	}
}

func (w *worker) handleHistory(args []string, asJSON bool) workerReply {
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
		return workerError("history", 2, kindStore, err.Error(), true)
	}
	if !found {
		return workerError("history", 3, kindNotFound, fmt.Sprintf("нет %s/%s", proj, key), true)
	}
	return workerReply{
		exit:   0,
		stdout: workerEnvelope("history", 0, out, nil),
	}
}
