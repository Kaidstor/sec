import { invoke } from "@tauri-apps/api/core";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import { Dices, Link2, Plus, Search, Send, Settings } from "lucide-react";
import { memo, useEffect, useMemo, useState } from "react";
import { SecretList } from "./components/SecretList";
import { UpdateToast } from "./components/UpdateToast";
import { WhatsNewDialog } from "./components/WhatsNewDialog";
import { AddSecretDialog, EditSecretDialog, GenerateSecretDialog } from "./components/dialogs/forms";
import { HistoryDialog, LinksDialog, SettingsDialog, ShareDialog, ShareValueDialog } from "./components/dialogs/panels";
import { ConfirmDialog, IconButton, RefreshButton, cn } from "./components/ui";
import { MIN_CLI, cliStatus, isBelowMin } from "./lib/cliUpdate";
import { isKey } from "./lib/keys";
import { initUpdater } from "./lib/updater";
import { isMac } from "./lib/platform";
import { plural } from "./lib/plural";
import { KEY_RE, PROJ_RE } from "./lib/sec";
import { dragWindow, onWindowFocus } from "./lib/window";
import { useApp } from "./store";

export default function App() {
  const dialog = useApp((s) => s.dialog);
  const hasConfirm = useApp((s) => s.confirm !== null);
  const [addRequest, setAddRequest] = useState<{ path: string | null } | null>(null);

  useEffect(() => {
    void useApp.getState().refresh();
  }, []);

  // Стор могли поменять из CLI, пока окно было в фоне.
  useEffect(() => onWindowFocus(() => void useApp.getState().refresh({ silent: true })), []);

  useEffect(() => initUpdater(), []);

  // Откладываем проверку CLI на 500 мс, чтобы sec version и cli_install
  // не конкурировали с первичным sec ls --json при запуске.
  useEffect(() => {
    const timer = setTimeout(() => {
      void cliStatus(false).then((s) => {
        if (isBelowMin(s))
          useApp
            .getState()
            .showToast(`CLI sec ${s.version} старше нужного приложению ${MIN_CLI} — обнови его в Настройках (⌘,)`);
      });
    }, 500);
    return () => clearTimeout(timer);
  }, []);

  // Окно создано скрытым (visible: false) — показываем после коммита
  // React-дерева. Не ждать rAF: у скрытого окна WKWebView не рисует кадры,
  // колбэк не вызовется и показ уйдёт в 4-секундную страховку в lib.rs.
  useEffect(() => {
    // Фокус ставим только после показа окна: скрытый вебвью его не удержит.
    void invoke("reveal_main_window")
      .catch(() => {})
      .finally(() => {
        if (!useApp.getState().dialog) document.getElementById("search")?.focus();
      });
  }, []);

  useEffect(() => {
    if (!isMac) return;
    let active = true;
    const readRequest = async () => {
      if (!active) return;
      try {
        const request = await invoke<{ path: string | null } | null>("take_add_request");
        if (active && request) setAddRequest(request);
      } catch {
        if (active) useApp.getState().showToast("Не удалось открыть ссылку sec", "error");
      }
    };
    const subscription = getCurrentWebviewWindow().listen("sec:add-request", () => void readRequest());
    void subscription.then(readRequest).catch(() => {
      if (active) useApp.getState().showToast("Не удалось подключить ссылки sec", "error");
    });
    return () => {
      active = false;
      void subscription.then((unlisten) => unlisten()).catch(() => {});
    };
  }, []);

  useEffect(() => {
    if (!addRequest || dialog || hasConfirm) return;
    setAddRequest(null);
    const { openDialog, showToast } = useApp.getState();
    if (addRequest.path === null) {
      openDialog({ type: "add" });
      return;
    }
    const [project, key, extra] = addRequest.path.split("/");
    if (!project || !key || extra !== undefined || !PROJ_RE.test(project) || !KEY_RE.test(key)) {
      showToast("В ссылке sec укажи путь в формате проект/КЛЮЧ", "error");
      return;
    }
    openDialog({ type: "add", project, key });
  }, [addRequest, hasConfirm, dialog]);

  // ⌘F/⌘K — в поиск, ⌘N — новый секрет, ⌘R — обновить, ⌘, — настройки
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = isMac ? e.metaKey : e.ctrlKey;
      if (!mod) return;
      const { openDialog, refresh } = useApp.getState();
      if (isKey(e, "f") || isKey(e, "k")) {
        e.preventDefault();
        document.getElementById("search")?.focus();
      } else if (isKey(e, "n")) {
        e.preventDefault();
        openDialog({ type: "add" });
      } else if (isKey(e, "r")) {
        e.preventDefault();
        void refresh();
      } else if (e.key === "," || e.code === "Comma") {
        e.preventDefault();
        openDialog({ type: "settings" });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="flex h-full flex-col bg-zinc-950 text-[13px] text-zinc-100 antialiased">
      <header
        onMouseDown={dragWindow}
        className={cn(
          "flex h-10 shrink-0 items-center gap-2 border-b border-zinc-800 bg-zinc-925 pr-3",
          isMac ? "pl-24" : "pl-4",
        )}
      >
        <span className="font-mono text-[15px] font-extrabold tracking-tight text-zinc-100">
          sec<span className="text-sky-500">.</span>
        </span>
        <SearchBar />
        <HeaderActions />
      </header>

      <main className="flex min-h-0 flex-1 flex-col">
        <SecretList />
      </main>

      <footer className="flex h-6 shrink-0 items-center gap-3 border-t border-zinc-800 bg-zinc-925 px-1.5 text-[11px] text-zinc-500">
        <Counts />
        <ToastBanner />
        <button
          title="Настройки (⌘,)"
          onClick={() => useApp.getState().openDialog({ type: "settings" })}
          className="flex items-center gap-1 rounded px-1.5 py-0.5 transition-colors hover:bg-zinc-800/80 hover:text-zinc-300"
        >
          <Settings size={11} />
        </button>
      </footer>

      {dialog?.type === "add" && <AddSecretDialog initialProject={dialog.project} initialKey={dialog.key} />}
      {dialog?.type === "generate" && <GenerateSecretDialog initialProject={dialog.project} />}
      {dialog?.type === "edit" && <EditSecretDialog project={dialog.project} entry={dialog.entry} />}
      {dialog?.type === "history" && <HistoryDialog project={dialog.project} entry={dialog.entry} />}
      {dialog?.type === "share" && <ShareDialog project={dialog.project} secretKey={dialog.key} />}
      {dialog?.type === "share-value" && <ShareValueDialog />}
      {dialog?.type === "links" && <LinksDialog />}
      {dialog?.type === "settings" && <SettingsDialog />}
      <ConfirmDialog />
      <UpdateToast />
      <WhatsNewDialog />
    </div>
  );
}

const SearchBar = memo(function SearchBar() {
  const filter = useApp((s) => s.filter);
  const setFilter = useApp((s) => s.setFilter);
  return (
    <div className="relative ml-2 w-72 max-w-full">
      <Search size={12} className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-zinc-600" />
      <input
        id="search"
        spellCheck={false}
        autoCorrect="off"
        autoCapitalize="off"
        placeholder="Проект или ключ…  (⌘F)"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        onKeyDown={(e) => e.key === "Escape" && setFilter("")}
        className={cn(
          "h-6 w-full rounded-md border border-zinc-800 bg-zinc-900 pl-6 pr-2 text-[12px]",
          "text-zinc-100 placeholder:text-zinc-600 focus:border-sky-600 focus:outline-none",
        )}
      />
    </div>
  );
});

const HeaderActions = memo(function HeaderActions() {
  const loading = useApp((s) => s.loading);
  return (
    <span className="ml-auto flex items-center gap-0.5">
      <RefreshButton loading={loading} onClick={() => void useApp.getState().refresh()} />
      <IconButton title="Добавить секрет (⌘N)" onClick={() => useApp.getState().openDialog({ type: "add" })}>
        <Plus size={14} />
      </IconButton>
      <IconButton title="Сгенерировать секрет" onClick={() => useApp.getState().openDialog({ type: "generate" })}>
        <Dices size={13} />
      </IconButton>
      <IconButton
        title="Поделиться значением — одноразовая ссылка, мимо стора"
        onClick={() => useApp.getState().openDialog({ type: "share-value" })}
      >
        <Send size={13} />
      </IconButton>
      <IconButton title="Активные share-ссылки" onClick={() => useApp.getState().openDialog({ type: "links" })}>
        <Link2 size={13} />
      </IconButton>
    </span>
  );
});

const ToastBanner = memo(function ToastBanner() {
  const toast = useApp((s) => s.toast);
  return (
    <span
      className={cn(
        "ml-auto max-w-[70%] truncate",
        toast && "pr-1.5",
        toast?.kind === "error" ? "text-red-400" : toast?.kind === "success" ? "text-emerald-400" : "text-zinc-300",
      )}
      title={toast?.message}
    >
      {toast ? toast.message.split("\n")[0] : null}
    </span>
  );
});

const Counts = memo(function Counts() {
  const data = useApp((s) => s.data);
  const summary = useMemo(() => {
    if (!data) return null;
    const projects = Object.keys(data).length;
    const keys = Object.values(data).reduce((n, arr) => n + arr.length, 0);
    return { projects, keys };
  }, [data]);

  if (!summary) return <span>sec</span>;
  return (
    <span>
      {summary.projects} {plural(summary.projects, ["проект", "проекта", "проектов"])} · {summary.keys}{" "}
      {plural(summary.keys, ["ключ", "ключа", "ключей"])}
    </span>
  );
});
