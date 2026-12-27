import { create } from "zustand";
import { applyTheme, cachedThemeId } from "./lib/themes";
import { SecretEntry, SecretStore, parseSecJSON, runSecFull } from "./lib/sec";

export type Toast = { message: string; kind: "info" | "success" | "error" };

export type Dialog =
  | { type: "add"; project?: string; key?: string }
  | { type: "generate"; project?: string }
  | { type: "edit"; project: string; entry: SecretEntry }
  | { type: "history"; project: string; entry: SecretEntry }
  | { type: "share"; project: string; key?: string }
  | { type: "share-value" }
  | { type: "links" }
  | { type: "settings" }
  | null;

interface ConfirmState {
  title: string;
  message?: string;
  confirmLabel?: string;
  danger?: boolean;
  resolve: (ok: boolean) => void;
}

interface AppState {
  data: SecretStore | null;
  loading: boolean;
  loadError: string | null;
  filter: string;
  lastProject: string | null;
  toast: Toast | null;
  dialog: Dialog;
  confirm: ConfirmState | null;
  themeId: string;

  refresh: (opts?: { silent?: boolean }) => Promise<void>;
  setFilter: (v: string) => void;
  rememberProject: (p: string) => void;
  showToast: (message: string, kind?: Toast["kind"]) => void;
  openDialog: (d: Dialog) => void;
  askConfirm: (opts: Omit<ConfirmState, "resolve">) => Promise<boolean>;
  resolveConfirm: (ok: boolean) => void;
  setTheme: (id: string) => void;
}

let toastTimer: ReturnType<typeof setTimeout> | undefined;
let inFlightRefresh: Promise<void> | null = null;
let queuedRefresh = false;
let lastRawLs: string | null = null;
let lastLsGen: number | null = null;
let lastRefreshAt = 0;
const LAST_PROJECT_KEY = "sec.lastProject";

export const useApp = create<AppState>((set, get) => ({
  data: null,
  loading: false,
  loadError: null,
  filter: "",
  lastProject: localStorage.getItem(LAST_PROJECT_KEY),
  toast: null,
  dialog: null,
  confirm: null,
  themeId: cachedThemeId(),

  refresh: (opts) => {
    const silent = !!opts?.silent && get().data !== null;
    // Стартовый reveal_main_window вызывает focus следом за mount refresh —
    // не ставим повторный ls --json в очередь в первые 400 мс.
    if (opts?.silent && Date.now() - lastRefreshAt < 400) {
      return inFlightRefresh ?? Promise.resolve();
    }
    if (inFlightRefresh) {
      queuedRefresh = true;
      return inFlightRefresh;
    }
    lastRefreshAt = Date.now();
    if (!silent) set({ loading: true });
    inFlightRefresh = (async () => {
      try {
        do {
          queuedRefresh = false;
          try {
            const since = get().data !== null ? (lastLsGen ?? undefined) : undefined;
            const res = await runSecFull(["ls", "--json"], undefined, since);
            lastRefreshAt = Date.now();
            if (res.unchanged && get().data !== null) {
              if (!queuedRefresh && get().loading) set({ loading: false, loadError: null });
              continue;
            }
            if (res.gen) lastLsGen = res.gen;
            const raw = res.stdout;
            if (raw === lastRawLs && get().data !== null) {
              if (!queuedRefresh && get().loading) set({ loading: false, loadError: null });
              continue;
            }
            const data = parseSecJSON<SecretStore>(raw, {});
            lastRawLs = raw;
            set({ data, loading: queuedRefresh, loadError: null });
          } catch (err) {
            set({ loading: queuedRefresh, loadError: String(err) });
          }
        } while (queuedRefresh);
      } finally {
        inFlightRefresh = null;
        queuedRefresh = false;
      }
    })();
    return inFlightRefresh;
  },

  setFilter: (v) => set({ filter: v }),

  // Только localStorage: lastProject в стейте читается один раз на старте,
  // иначе секция прыгает наверх прямо под курсором при копировании.
  rememberProject: (p) => {
    localStorage.setItem(LAST_PROJECT_KEY, p);
  },

  showToast: (message, kind = "error") => {
    set({ toast: { message, kind } });
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => set({ toast: null }), 6000);
  },

  openDialog: (d) => set({ dialog: d }),

  askConfirm: (opts) =>
    new Promise<boolean>((resolve) => {
      set({ confirm: { ...opts, resolve } });
    }),

  resolveConfirm: (ok) => {
    get().confirm?.resolve(ok);
    set({ confirm: null });
  },

  setTheme: (id) => {
    applyTheme(id);
    set({ themeId: id });
  },
}));
