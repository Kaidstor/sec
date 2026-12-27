import {
  AtSign,
  Clock,
  Copy,
  Dices,
  Eye,
  FileText,
  History,
  Key,
  Link2,
  Lock,
  Pencil,
  Plus,
  Share,
  Timer,
  Trash2,
} from "lucide-react";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import {
  ComponentType,
  ReactNode,
  UIEvent,
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
import { useShallow } from "zustand/react/shallow";
import {
  SecretEntry,
  getOutCommand,
  isBinaryEntry,
  keyArgs,
  runSec,
  splitProject,
} from "../lib/sec";
import { useApp } from "../store";
import { IconButton, cn } from "./ui";

const HEADER_HEIGHT = 29;
const ROW_HEIGHT = 32;
const OVERSCAN = 8;

const SHORT_DATE = new Intl.DateTimeFormat("ru-RU", {
  day: "2-digit",
  month: "2-digit",
  year: "2-digit",
});

const KIND_COLOR: Record<string, string> = {
  password: "border-amber-500/40 bg-amber-500/10 text-amber-400",
  apikey: "border-sky-500/40 bg-sky-500/10 text-sky-400",
  totp: "border-emerald-500/40 bg-emerald-500/10 text-emerald-400",
  env: "border-violet-400/40 bg-violet-400/10 text-violet-400",
  config: "border-zinc-600 bg-zinc-800/60 text-zinc-400",
  file: "border-zinc-600 bg-zinc-800/60 text-zinc-400",
};

const shortDateCache = new Map<string, string>();

function formatShortDate(iso: string): string {
  const cached = shortDateCache.get(iso);
  if (cached !== undefined) return cached;
  const d = new Date(iso);
  const formatted = Number.isNaN(d.getTime()) ? "Invalid Date" : SHORT_DATE.format(d);
  if (shortDateCache.size > 10_000) shortDateCache.clear();
  shortDateCache.set(iso, formatted);
  return formatted;
}

interface IndexedEntry {
  entry: SecretEntry;
  hay: string;
  formattedDate: string;
}

interface IndexedProject {
  project: string;
  service: string;
  profile?: string;
  entries: IndexedEntry[];
}

interface HeaderItem {
  kind: "header";
  project: string;
  service: string;
  profile?: string;
  count: number;
  top: number;
  height: typeof HEADER_HEIGHT;
  sectionIndex: number;
}

interface RowItem {
  kind: "row";
  project: string;
  entry: SecretEntry;
  formattedDate: string;
  top: number;
  height: typeof ROW_HEIGHT;
  sectionIndex: number;
}

type FlatItem = HeaderItem | RowItem;

interface ContextMenuState {
  x: number;
  y: number;
  project: string;
  entry: SecretEntry;
}

function findFirstVisible(items: FlatItem[], scrollTop: number): number {
  let lo = 0;
  let hi = items.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (items[mid].top + items[mid].height <= scrollTop) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

function findEndVisible(items: FlatItem[], bottom: number): number {
  let lo = 0;
  let hi = items.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (items[mid].top < bottom) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

async function copySecretValue(project: string, entry: SecretEntry, extra: string[] = []) {
  const { showToast, rememberProject } = useApp.getState();
  const ref = `${project}/${entry.key}`;
  const isBinary = isBinaryEntry(entry);
  const isTotp = entry.meta?.kind === "totp";
  try {
    if (isBinary) {
      // бинарный (файловый) секрет в буфер не отдаётся — даём готовую команду
      await writeText(getOutCommand(project, entry.key));
      showToast(`${ref} — бинарный: команда выгрузки в буфере`, "info");
    } else if (isTotp) {
      await runSec(keyArgs("otp", project, entry.key, "--clip"));
      showToast(`TOTP ${ref} — в буфере`, "success");
    } else {
      await runSec(keyArgs("get", project, entry.key, "--clip", ...extra));
      showToast(`${ref} — в буфере (значение не показано)`, "success");
    }
    rememberProject(project);
  } catch (err) {
    showToast(String(err));
  }
}

async function peekSecret(project: string, entry: SecretEntry) {
  const { showToast } = useApp.getState();
  const ref = `${project}/${entry.key}`;
  try {
    const out = await runSec(keyArgs("get", project, entry.key, "--peek"));
    showToast(`${ref}: ${out.trim()}`, "info");
  } catch (err) {
    showToast(String(err));
  }
}

async function copySecretRef(project: string, entry: SecretEntry) {
  const { showToast } = useApp.getState();
  const ref = `${project}/${entry.key}`;
  try {
    await writeText(ref);
    showToast(`${ref} — путь в буфере`, "success");
  } catch (err) {
    showToast(String(err));
  }
}

async function removeSecret(project: string, entry: SecretEntry) {
  const { askConfirm, showToast, refresh } = useApp.getState();
  const ref = `${project}/${entry.key}`;
  const ok = await askConfirm({
    title: `Удалить ${ref}?`,
    message: "Ключ будет удалён из хранилища sec.",
    confirmLabel: "Удалить",
    danger: true,
  });
  if (!ok) return;
  try {
    const out = await runSec(keyArgs("rm", project, entry.key));
    showToast(out.trim() || `${ref} удалён`, "success");
    void refresh();
  } catch (err) {
    showToast(String(err));
  }
}

export const SecretList = memo(function SecretList() {
  const { data, loading, loadError, filter, lastProject } = useApp(
    useShallow((s) => ({
      data: s.data,
      // Подписка только на первичную загрузку: фоновый refresh() не перерисовывает список.
      loading: s.data === null && s.loading,
      loadError: s.loadError,
      filter: s.filter,
      lastProject: s.lastProject,
    })),
  );

  const [scrollEl, setScrollEl] = useState<HTMLDivElement | null>(null);
  const [viewportHeight, setViewportHeight] = useState(0);
  const [menu, setMenu] = useState<ContextMenuState | null>(null);
  const scrollTopRef = useRef(0);
  const rafRef = useRef<number | null>(null);

  const indexedProjects = useMemo<IndexedProject[]>(() => {
    if (!data) return [];
    const projects = Object.keys(data).sort();
    // Проект прошлого сеанса — первой секцией. Порядок фиксируется на запуске
    // (rememberProject не трогает стейт): пока окно открыто, список не прыгает,
    // серию login+pass можно копировать с одного места.
    if (lastProject && projects.includes(lastProject)) {
      projects.splice(projects.indexOf(lastProject), 1);
      projects.unshift(lastProject);
    }
    return projects.map((project) => {
      const { service, profile } = splitProject(project);
      const entries = (data[project] ?? []).map((entry) => ({
        entry,
        hay: `${project} ${entry.key} ${entry.meta?.note ?? ""} ${entry.meta?.kind ?? ""}`.toLowerCase(),
        formattedDate: formatShortDate(entry.updatedAt),
      }));
      return { project, service, profile, entries };
    });
  }, [data, lastProject]);

  const { items, sectionHeaders, sectionEnds, totalHeight } = useMemo(() => {
    const trimmed = filter.trim().toLowerCase();
    const terms = trimmed ? trimmed.split(/\s+/) : null;
    const flat: FlatItem[] = [];
    const headers: HeaderItem[] = [];
    const ends: number[] = [];
    let offset = 0;

    for (const proj of indexedProjects) {
      const matched = terms
        ? proj.entries.filter((e) => terms.every((t) => e.hay.includes(t)))
        : proj.entries;
      if (matched.length === 0) continue;

      const sectionIndex = headers.length;
      const header: HeaderItem = {
        kind: "header",
        project: proj.project,
        service: proj.service,
        profile: proj.profile,
        count: matched.length,
        top: offset,
        height: HEADER_HEIGHT,
        sectionIndex,
      };
      flat.push(header);
      headers.push(header);
      offset += HEADER_HEIGHT;

      for (const item of matched) {
        flat.push({
          kind: "row",
          project: proj.project,
          entry: item.entry,
          formattedDate: item.formattedDate,
          top: offset,
          height: ROW_HEIGHT,
          sectionIndex,
        });
        offset += ROW_HEIGHT;
      }
      ends.push(offset);
    }

    return { items: flat, sectionHeaders: headers, sectionEnds: ends, totalHeight: offset };
  }, [indexedProjects, filter]);

  const layoutRef = useRef({ items, sectionHeaders, sectionEnds, viewportHeight });
  layoutRef.current = { items, sectionHeaders, sectionEnds, viewportHeight };

  const computeWindow = useCallback((top: number) => {
    const { items: list, sectionHeaders: hdrs, sectionEnds: ends, viewportHeight: vh } = layoutRef.current;
    const effectiveHeight = vh || window.innerHeight || 800;
    const effectiveScrollTop = Math.max(0, top);
    const firstVisible = findFirstVisible(list, effectiveScrollTop);
    const endVisible = findEndVisible(list, effectiveScrollTop + effectiveHeight);
    const startIdx = Math.max(0, firstVisible - OVERSCAN);
    const endIdx = Math.min(list.length, endVisible + OVERSCAN);
    let stickyIdx = -1;
    let stickyOffset = 0;
    if (effectiveScrollTop > 0 && list.length > 0) {
      const firstIdx = Math.min(firstVisible, list.length - 1);
      const active = hdrs[list[firstIdx].sectionIndex];
      if (active && effectiveScrollTop > active.top) {
        stickyIdx = active.sectionIndex;
        stickyOffset = Math.min(0, ends[active.sectionIndex] - effectiveScrollTop - HEADER_HEIGHT);
      }
    }
    return { startIdx, endIdx, stickyIdx, stickyOffset };
  }, []);

  const [win, setWin] = useState(() => computeWindow(0));

  const syncWindow = useCallback(
    (top: number) => {
      scrollTopRef.current = top;
      const next = computeWindow(top);
      setWin((prev) =>
        prev.startIdx === next.startIdx &&
        prev.endIdx === next.endIdx &&
        prev.stickyIdx === next.stickyIdx &&
        prev.stickyOffset === next.stickyOffset
          ? prev
          : next,
      );
    },
    [computeWindow],
  );

  useEffect(() => {
    if (!scrollEl) return;
    setViewportHeight(scrollEl.clientHeight);
    syncWindow(scrollEl.scrollTop);
    const ro = new ResizeObserver(() => {
      setViewportHeight(scrollEl.clientHeight);
    });
    ro.observe(scrollEl);
    return () => {
      ro.disconnect();
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, [scrollEl, syncWindow]);

  useEffect(() => {
    if (scrollEl) {
      scrollEl.scrollTop = 0;
      syncWindow(0);
    }
  }, [filter, scrollEl, syncWindow]);

  useEffect(() => {
    syncWindow(scrollEl ? scrollEl.scrollTop : scrollTopRef.current);
  }, [items, viewportHeight, scrollEl, syncWindow]);

  const openMenu = useCallback((x: number, y: number, project: string, entry: SecretEntry) => {
    setMenu({ x, y, project, entry });
  }, []);

  const closeMenu = useCallback(() => setMenu(null), []);

  const handleScroll = useCallback(
    (e: UIEvent<HTMLDivElement>) => {
      const nextTop = e.currentTarget.scrollTop;
      scrollTopRef.current = nextTop;
      setMenu((m) => (m ? null : m));
      if (rafRef.current === null) {
        rafRef.current = requestAnimationFrame(() => {
          rafRef.current = null;
          syncWindow(scrollTopRef.current);
        });
      }
    },
    [syncWindow],
  );

  if (loadError) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-2 text-zinc-500">
        <Lock size={28} className="text-zinc-600" />
        <div className="max-w-md whitespace-pre-wrap text-center text-[12px]">{loadError}</div>
      </div>
    );
  }
  if (!data) {
    return (
      <div className="flex flex-1 items-center justify-center text-[12px] text-zinc-600">
        {loading ? "Загрузка…" : ""}
      </div>
    );
  }

  if (items.length === 0) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-2 text-zinc-500">
        <Lock size={28} className="text-zinc-600" />
        <div className="text-[13px]">{filter ? "Ничего не нашлось" : "Секретов нет"}</div>
        {!filter && (
          <div className="text-[11px] text-zinc-600">
            Добавь первую пару — кнопкой «+» сверху или `sec set` в терминале
          </div>
        )}
      </div>
    );
  }

  const startIdx = Math.min(win.startIdx, items.length);
  const endIdx = Math.min(win.endIdx, items.length);
  const stickyHeader = win.stickyIdx >= 0 ? (sectionHeaders[win.stickyIdx] ?? null) : null;
  const stickyOffset = win.stickyOffset;

  return (
    <>
      <div ref={setScrollEl} onScroll={handleScroll} className="relative flex-1 overflow-y-auto pb-4">
        {stickyHeader && (
          <div className="sticky top-0 z-20 h-0 overflow-visible">
            <div style={stickyOffset < 0 ? { transform: `translateY(${stickyOffset}px)` } : undefined}>
              <SectionHeader
                project={stickyHeader.project}
                service={stickyHeader.service}
                profile={stickyHeader.profile}
                count={stickyHeader.count}
              />
            </div>
          </div>
        )}
        <div className="relative" style={{ height: totalHeight }}>
          {items.slice(startIdx, endIdx).map((item) =>
            item.kind === "header" ? (
              <SectionHeader
                key={`h:${item.project}`}
                project={item.project}
                service={item.service}
                profile={item.profile}
                count={item.count}
                top={item.top}
              />
            ) : (
              <SecretRow
                key={`r:${item.project}/${item.entry.key}`}
                project={item.project}
                entry={item.entry}
                formattedDate={item.formattedDate}
                top={item.top}
                onContextMenu={openMenu}
              />
            ),
          )}
        </div>
        <div className="px-4 pt-3 text-[11px] text-zinc-600">
          Клик по строке копирует значение в буфер. Правый клик — все действия.
        </div>
      </div>
      {menu && <SecretContextMenu menu={menu} onClose={closeMenu} />}
    </>
  );
});

const SectionHeader = memo(function SectionHeader({
  project,
  service,
  profile,
  count,
  top,
}: {
  project: string;
  service: string;
  profile?: string;
  count: number;
  top?: number;
}) {
  return (
    <div
      style={top !== undefined ? { top } : undefined}
      className={cn(
        "group/hdr flex h-[29px] items-center gap-2 border-b border-zinc-800 bg-zinc-925 px-4",
        top !== undefined && "absolute inset-x-0 z-10",
      )}
    >
      <span className="font-mono text-[11px] font-semibold tracking-wider text-zinc-400">{service}</span>
      {profile && (
        <span className="rounded border border-sky-500/40 bg-sky-500/10 px-1 py-px font-mono text-[9px] font-semibold text-sky-400">
          {profile}
        </span>
      )}
      <span className="text-[10px] text-zinc-600">{count}</span>
      <span className="ml-auto flex items-center gap-0.5 opacity-0 transition-opacity group-hover/hdr:opacity-100">
        <IconButton
          title={`Добавить секрет в «${project}»`}
          onClick={() => useApp.getState().openDialog({ type: "add", project })}
        >
          <Plus size={12} />
        </IconButton>
        <IconButton
          title={`Сгенерировать секрет в «${project}»`}
          onClick={() => useApp.getState().openDialog({ type: "generate", project })}
        >
          <Dices size={12} />
        </IconButton>
        <IconButton
          title="Поделиться паком (ссылка на весь проект)"
          onClick={() => useApp.getState().openDialog({ type: "share", project })}
        >
          <Share size={12} />
        </IconButton>
      </span>
    </div>
  );
});

const SecretRow = memo(function SecretRow({
  project,
  entry,
  formattedDate,
  top,
  onContextMenu,
}: {
  project: string;
  entry: SecretEntry;
  formattedDate: string;
  top: number;
  onContextMenu: (x: number, y: number, project: string, entry: SecretEntry) => void;
}) {
  const [hovered, setHovered] = useState(false);
  const kind = entry.meta?.kind;
  const isTotp = kind === "totp";
  const isBinary = isBinaryEntry(entry);

  return (
    <div
      style={{ top }}
      className="group absolute inset-x-0 flex h-8 cursor-default items-center gap-2 border-b border-zinc-900 px-4 hover:bg-zinc-900"
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      onClick={() => void copySecretValue(project, entry)}
      onContextMenu={(e) => {
        e.preventDefault();
        onContextMenu(e.clientX, e.clientY, project, entry);
      }}
      title={isBinary ? "Клик — скопировать команду выгрузки" : "Клик — скопировать значение в буфер"}
    >
      {isBinary ? (
        <FileText size={13} className="shrink-0 text-zinc-500" />
      ) : isTotp ? (
        <Clock size={13} className="shrink-0 text-emerald-500" />
      ) : (
        <Key size={13} className="shrink-0 text-zinc-500" />
      )}
      <span className="shrink-0 font-mono text-[12px] text-zinc-100">{entry.key}</span>
      {entry.ref && (
        <span title={`ссылка на ${entry.ref}`}>
          <Link2 size={11} className="shrink-0 text-sky-500" />
        </span>
      )}
      {entry.meta?.note && <span className="truncate text-[11px] text-zinc-500">{entry.meta.note}</span>}

      <span className="ml-auto flex shrink-0 items-center gap-2">
        {hovered && (
          <span
            className="flex items-center gap-0.5"
            onClick={(e) => e.stopPropagation()}
          >
            <IconButton
              title="Поделиться ссылкой"
              onClick={() => useApp.getState().openDialog({ type: "share", project, key: entry.key })}
            >
              <Share size={12} />
            </IconButton>
            <IconButton
              title="Редактировать"
              onClick={() => useApp.getState().openDialog({ type: "edit", project, entry })}
            >
              <Pencil size={12} />
            </IconButton>
            <IconButton
              title="Удалить"
              className="hover:text-red-400"
              onClick={() => void removeSecret(project, entry)}
            >
              <Trash2 size={12} />
            </IconButton>
          </span>
        )}
        {kind && (
          <span
            className={cn(
              "rounded border px-1 py-px text-[9px] font-semibold",
              KIND_COLOR[kind] ?? "border-zinc-600 text-zinc-400",
            )}
          >
            {kind}
          </span>
        )}
        {entry.history > 0 && (
          <span className="text-[10px] text-zinc-600" title="версий в истории">
            +{entry.history}
          </span>
        )}
        <span className="w-14 text-right text-[10px] text-zinc-600">
          {isBinary ? `${entry.chars} Б` : `${entry.chars} симв.`}
        </span>
        <span className="w-16 text-right text-[10px] text-zinc-600" title={`обновлён ${entry.updatedAt}`}>
          {formattedDate}
        </span>
      </span>
    </div>
  );
});

function MenuItem({
  icon: Icon,
  iconClassName,
  className,
  onClick,
  children,
}: {
  icon: ComponentType<{ size?: number | string; className?: string }>;
  iconClassName?: string;
  className?: string;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      role="menuitem"
      onClick={onClick}
      className={cn(
        "flex w-full select-none items-center gap-2 rounded px-2 py-1 text-left outline-none",
        "cursor-default text-zinc-200 hover:bg-zinc-700/60 hover:text-zinc-50",
        "focus-visible:bg-zinc-700/60 focus-visible:text-zinc-50",
        className,
      )}
    >
      <Icon size={13} className={iconClassName ?? "text-zinc-500"} />
      {children}
    </button>
  );
}

const SecretContextMenu = memo(function SecretContextMenu({
  menu,
  onClose,
}: {
  menu: ContextMenuState;
  onClose: () => void;
}) {
  const menuRef = useRef<HTMLDivElement>(null);
  const { project, entry } = menu;
  const ref = `${project}/${entry.key}`;
  const isTotp = entry.meta?.kind === "totp";
  const isBinary = isBinaryEntry(entry);

  useLayoutEffect(() => {
    const el = menuRef.current;
    if (!el) return;
    const pad = 8;
    const rect = el.getBoundingClientRect();
    const left = Math.max(pad, Math.min(menu.x, window.innerWidth - rect.width - pad));
    const top = Math.max(pad, Math.min(menu.y, window.innerHeight - rect.height - pad));
    el.style.left = `${left}px`;
    el.style.top = `${top}px`;
  }, [menu.x, menu.y, project, entry]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("blur", onClose);
    window.addEventListener("resize", onClose);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("blur", onClose);
      window.removeEventListener("resize", onClose);
    };
  }, [onClose]);

  const run = (fn: () => void) => () => {
    onClose();
    fn();
  };

  return createPortal(
    <div
      className="fixed inset-0 z-50"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      onContextMenu={(e) => {
        e.preventDefault();
        onClose();
      }}
      onWheel={onClose}
    >
      <div
        ref={menuRef}
        role="menu"
        style={{ left: menu.x, top: menu.y }}
        onContextMenu={(e) => e.preventDefault()}
        className={cn(
          "fixed min-w-48 rounded-md border border-zinc-700 bg-zinc-900 p-1",
          "text-[12px] text-zinc-200 shadow-xl shadow-black/50 outline-none",
        )}
      >
        <MenuItem icon={Copy} onClick={run(() => void copySecretValue(project, entry))}>
          {isBinary ? "Скопировать команду выгрузки" : isTotp ? "Скопировать код" : "Скопировать значение"}
        </MenuItem>
        {!isBinary && !isTotp && (
          <MenuItem icon={Timer} onClick={run(() => void copySecretValue(project, entry, ["--clear-after", "60s"]))}>
            Скопировать с очисткой буфера через 60с
          </MenuItem>
        )}
        <MenuItem icon={AtSign} onClick={run(() => void copySecretRef(project, entry))}>
          Скопировать путь {ref}
        </MenuItem>
        <MenuItem icon={Eye} onClick={run(() => void peekSecret(project, entry))}>
          Маска значения (peek)
        </MenuItem>
        <div role="separator" className="my-1 h-px bg-zinc-800" />
        <MenuItem
          icon={Share}
          onClick={run(() => useApp.getState().openDialog({ type: "share", project, key: entry.key }))}
        >
          Поделиться ссылкой
        </MenuItem>
        <MenuItem icon={Pencil} onClick={run(() => useApp.getState().openDialog({ type: "edit", project, entry }))}>
          Редактировать
        </MenuItem>
        <MenuItem
          icon={History}
          onClick={run(() => useApp.getState().openDialog({ type: "history", project, entry }))}
        >
          История версий
        </MenuItem>
        <div role="separator" className="my-1 h-px bg-zinc-800" />
        <MenuItem
          icon={Trash2}
          iconClassName="text-red-400"
          className="text-red-400"
          onClick={run(() => void removeSecret(project, entry))}
        >
          Удалить
        </MenuItem>
      </div>
    </div>,
    document.body,
  );
});
