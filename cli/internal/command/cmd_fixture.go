package command

import (
	"fmt"
	"os"

	"github.com/kaidstor/sec/internal/fixture"
)

// fixtureCommand creates a brand-new reproducible synthetic sec vault at an
// explicit isolated path (--store). It NEVER implicitly reads SEC_STORE from
// the environment, NEVER overwrites existing files or symlinks (no-clobber),
// and NEVER accesses OS Keychain or key files.
func fixtureCommand(args []string) int {
	fs := newFlagSet("fixture")
	var storePath string
	var projects, entries, files, fileBytes, history int
	var seed int64
	var noLinks bool
	fs.StringVar(&storePath, "store", "", "явный путь к новому изолированному файлу стора (обязателен; перезапись запрещена)")
	fs.IntVar(&projects, "projects", 3, "число синтетических проектов")
	fs.IntVar(&entries, "entries", 12, "число обычных синтетических ключей")
	fs.IntVar(&files, "files", 2, "число файловых секретов (PEM + бинарные b64)")
	fs.IntVar(&fileBytes, "file-bytes", 1024, "размер каждого синтетического файлового секрета в байтах")
	fs.IntVar(&history, "history", 2, "число ключей с синтетической историей версий")
	fs.BoolVar(&noLinks, "no-links", false, "не создавать синтетические ссылки и наследование")
	fs.Int64Var(&seed, "seed", 1, "seed для воспроизводимой генерации")
	_ = fs.Parse(args)

	res, err := fixture.Generate(fixture.Options{
		StorePath:    storePath,
		KeyHex:       os.Getenv("SEC_KEY"),
		Projects:     projects,
		Entries:      entries,
		FileSecrets:  files,
		FileBytes:    fileBytes,
		History:      history,
		IncludeLinks: !noLinks,
		Seed:         seed,
	})
	if err != nil {
		return fail(2, kindUsage, "%v", err)
	}

	fmt.Fprintf(stdout, "синтетическое хранилище создано: %s\n", res.StorePath)
	fmt.Fprintf(stdout, "  проектов: %d, ключей: %d (обычных: %d, файловых: %d [текст: %d, бинарных: %d], ссылок: %d, версий истории: %d, seed: %d)\n",
		res.Projects, res.Entries, res.RegularEntries, res.FileSecrets,
		res.TextFiles, res.BinaryFiles, res.LinkEntries, res.HistoryVersions, res.Seed)
	emit(res)
	return 0
}
