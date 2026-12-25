//go:build ignore

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/kaidstor/sec/internal/store"
)

func main() {
	if os.Getenv("SEC_KEY") == "" || !strings.Contains(os.Getenv("SEC_STORE"), "sec-performance-") {
		panic("isolated fixture environment required")
	}
	n, err := strconv.Atoi(os.Getenv("SEC_PERF_KEYS"))
	if err != nil || (n != 1 && n != 726) {
		panic("unsupported fixture size")
	}
	st, _, backend, err := store.Begin(true)
	if err != nil || backend != "env" {
		panic("fixture must use an isolated env key")
	}
	defer st.Close()
	for i := 0; i < n; i++ {
		project := fmt.Sprintf("project%03d", i%83)
		if i%83 == 0 {
			project = "perf"
		}
		key := fmt.Sprintf("KEY_%04d", i)
		value := fmt.Sprintf("synthetic-value-%04d-abcdefghijklmnop", i)
		if i == 0 {
			key, value = "EXAMPLE", "synthetic-clipboard-measurement"
		}
		secret := store.Secret{Val: store.Text(value), UpdatedAt: "2026-10-25T00:00:00Z"}
		if n > 1 && i < 45 {
			secret.History = []store.Version{{Val: store.Text("synthetic-history-" + value), UpdatedAt: "2026-10-24T00:00:00Z"}}
		}
		if os.Getenv("SEC_PERF_LARGE") == "1" && i >= n-4 {
			secret.Val = store.Text(strings.Repeat(string(rune('a'+i%20)), 4<<20))
			secret.Meta = &store.Meta{Kind: "file", Filename: fmt.Sprintf("synthetic-%d.pem", i)}
		}
		st.Project(project)[key] = secret
	}
	if err := st.Commit(); err != nil {
		panic(err)
	}
}
