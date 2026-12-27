package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tempStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("SEC_STORE", filepath.Join(dir, "store.enc"))
	return dir
}

// Ротация уводит журнал в архив с датой, а не затирает предыдущее поколение:
// прежняя схема (audit.jsonl.1) теряла всё старше позапрошлой ротации.
func TestRotateKeepsGenerations(t *testing.T) {
	dir := tempStore(t)
	base := time.Date(2026, 1, 10, 12, 0, 0, 0, time.Local)

	for i, day := range []time.Time{base, base.AddDate(0, 6, 0), base.AddDate(1, 0, 0)} {
		if err := os.WriteFile(Path(), []byte(`{"ts":"x","op":"gen`+string(rune('0'+i))+`"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rotate(Path(), day)
	}
	archives := Archives()
	if len(archives) != 3 {
		t.Fatalf("ожидалось 3 архива, есть %d: %v", len(archives), archives)
	}
	if !strings.Contains(archives[0], "20260110") || !strings.Contains(archives[2], "20270110") {
		t.Errorf("архивы должны идти от старых к свежим: %v", archives)
	}
	_ = dir
}

// Архивы старше KeepDays подчищаются, но год данных остаётся всегда.
func TestRotatePrunesOlderThanKeepDays(t *testing.T) {
	tempStore(t)
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.Local)
	old := now.AddDate(0, 0, -KeepDays-10)
	fresh := now.AddDate(0, 0, -300) // почти год назад — обязан пережить ротацию

	for _, ts := range []time.Time{old, fresh} {
		name := filepath.Join(filepath.Dir(Path()), archivePrefix+ts.Format(archiveTimeFormat)+archiveSuffix)
		if err := os.WriteFile(name, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(Path(), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rotate(Path(), now)

	got := strings.Join(Archives(), " ")
	if strings.Contains(got, old.Format(archiveTimeFormat)) {
		t.Errorf("архив старше KeepDays должен удаляться: %s", got)
	}
	if !strings.Contains(got, fresh.Format(archiveTimeFormat)) {
		t.Errorf("данные за последний год терять нельзя: %s", got)
	}
}

// Read читает только текущий файл (быстрый путь sec log -n), ReadAll — всё.
func TestReadVsReadAll(t *testing.T) {
	tempStore(t)
	if err := os.WriteFile(Path(), []byte(`{"ts":"2026-01-01T00:00:00Z","op":"старое"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rotate(Path(), time.Date(2026, 2, 1, 0, 0, 0, 0, time.Local))
	Record("новое", "proj/KEY", "")

	if got := Read(); len(got) != 1 || got[0].Op != "новое" {
		t.Errorf("Read должен видеть только текущий файл: %+v", got)
	}
	all := ReadAll()
	if len(all) != 2 || all[0].Op != "старое" || all[1].Op != "новое" {
		t.Errorf("ReadAll должен склеивать архивы и текущий по времени: %+v", all)
	}
}

// Легаси-файл прежней схемы читается, но по возрасту не удаляется.
func TestLegacyArchiveIsRead(t *testing.T) {
	tempStore(t)
	if err := os.WriteFile(Path()+".1", []byte(`{"ts":"2025-01-01T00:00:00Z","op":"легаси"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	Record("свежее", "proj/KEY", "")
	all := ReadAll()
	if len(all) != 2 || all[0].Op != "легаси" {
		t.Errorf("audit.jsonl.1 должен попадать в ReadAll: %+v", all)
	}
}

func TestCallerNonEmpty(t *testing.T) {
	if c := Caller(); c == "" {
		t.Fatal("Caller() вернул пустую строку")
	}
}

func TestReadTailChunkBoundariesAndFilter(t *testing.T) {
	tempStore(t)
	var b strings.Builder
	// >40 KiB, пересекаем несколько 16 KiB чанков, включая битую строку и >16 KiB запись
	longDetail := strings.Repeat("d", 20*1024)
	b.WriteString(`{"ts":"t0","op":"get","target":"app/HUGE","detail":"` + longDetail + `"}` + "\n")
	for i := 1; i <= 400; i++ {
		if i == 200 {
			b.WriteString("not-json-line\n\n")
		}
		target := "other/KEY"
		if i%10 == 0 {
			target = "app/K"
		} else if i%10 == 5 {
			target = "app@prod/K"
		} else if i%10 == 3 {
			target = "app2/K"
		}
		b.WriteString(`{"ts":"t` + string(rune('0'+i%10)) + `","op":"get","target":"` + target + `","detail":"idx=` + strings.Repeat("x", 40) + `"}` + "\n")
	}
	b.WriteString(`{"ts":"last","op":"set","target":"app","detail":"final"}`) // без завершающего \n
	if err := os.WriteFile(Path(), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	got := ReadTail(5, "")
	if len(got) != 5 || got[4].TS != "last" || got[4].Target != "app" {
		t.Fatalf("ReadTail(5, ''): %+v", got)
	}

	filtered := ReadTail(3, "app")
	if len(filtered) != 3 {
		t.Fatalf("ReadTail(3, 'app'): len=%d %+v", len(filtered), filtered)
	}
	for _, e := range filtered {
		if e.Target == "app2/K" || e.Target == "other/KEY" {
			t.Errorf("лишняя запись прошла фильтр app: %+v", e)
		}
	}
	if filtered[2].Target != "app" || filtered[1].Target != "app/K" || filtered[0].Target != "app@prod/K" {
		t.Errorf("неверный порядок/состав ReadTail(3, 'app'): %+v", filtered)
	}

	allApp := ReadTail(0, "app")
	if len(allApp) != 82 || allApp[0].Target != "app/HUGE" || allApp[len(allApp)-1].Target != "app" {
		t.Fatalf("ReadTail(0, 'app'): len=%d first=%+v last=%+v", len(allApp), allApp[0].Target, allApp[len(allApp)-1].Target)
	}
	// >16 KiB строка на самом старте файла тоже читается обратным проходом
	allTail := ReadTail(100, "app")
	if len(allTail) != 82 || allTail[0].Target != "app/HUGE" {
		t.Fatalf("ReadTail(100, 'app') потерял >16 KiB строку: len=%d first=%+v", len(allTail), allTail[0].Target)
	}
}

func TestReadAllTailAcrossArchives(t *testing.T) {
	tempStore(t)
	t1 := time.Date(2026, 1, 1, 10, 0, 0, 0, time.Local)
	t2 := time.Date(2026, 2, 1, 10, 0, 0, 0, time.Local)

	if err := os.WriteFile(Path(), []byte(
		`{"ts":"1","op":"get","target":"app/OLD1"}`+"\n"+
			`{"ts":"2","op":"get","target":"other/X"}`+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	rotate(Path(), t1)

	if err := os.WriteFile(Path(), []byte(
		`{"ts":"3","op":"get","target":"app/MID1"}`+"\n"+
			`{"ts":"4","op":"get","target":"app/MID2"}`+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	rotate(Path(), t2)

	if err := os.WriteFile(Path(), []byte(
		`{"ts":"5","op":"get","target":"other/Y"}`+"\n"+
			`{"ts":"6","op":"get","target":"app/NEW1"}`+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	got := ReadAllTail(3, "app")
	if len(got) != 3 || got[0].TS != "3" || got[1].TS != "4" || got[2].TS != "6" {
		t.Fatalf("ReadAllTail(3, 'app') = %+v, want ts [3, 4, 6]", got)
	}
	got2 := ReadAllTail(2, "app")
	if len(got2) != 2 || got2[0].TS != "4" || got2[1].TS != "6" {
		t.Fatalf("ReadAllTail(2, 'app') = %+v, want ts [4, 6]", got2)
	}
}
