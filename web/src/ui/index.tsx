/**
 * 玄览 · 基础组件
 * 一套克制的深色组件：中性主按钮、朱砂只做点缀、紧凑密度。
 */
import * as React from "react";
import * as CheckboxPrimitive from "@radix-ui/react-checkbox";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import * as SwitchPrimitive from "@radix-ui/react-switch";
import * as TabsPrimitive from "@radix-ui/react-tabs";
import { Check, ChevronLeft, ChevronRight, Eye, EyeOff, Search, X } from "lucide-react";

/* ------------------------------------------------------------------ 按钮 */

type ButtonVariant = "default" | "primary" | "ghost" | "danger";

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: "sm" | "md";
  loading?: boolean;
  /** 只放图标的方形按钮 */
  icon?: boolean;
}

export function Button({
  variant = "default",
  size = "md",
  loading = false,
  icon = false,
  className,
  children,
  disabled,
  type = "button",
  ...rest
}: ButtonProps) {
  const cls = [
    "xl-btn",
    variant !== "default" && `xl-btn--${variant}`,
    size === "sm" && "xl-btn--sm",
    icon && "xl-btn--icon",
    loading && "is-loading",
    className,
  ]
    .filter(Boolean)
    .join(" ");
  return (
    <button {...rest} type={type} className={cls} disabled={disabled || loading} aria-busy={loading || undefined}>
      {loading && <span className="xl-btn__spin" aria-hidden />}
      {children}
    </button>
  );
}

/* ------------------------------------------------------------------ 输入 */

type InputProps = React.InputHTMLAttributes<HTMLInputElement> & {
  mono?: boolean;
  small?: boolean;
  auto?: boolean;
};

export const Input = React.forwardRef<HTMLInputElement, InputProps>(function Input(
  { mono, small, auto, className, ...rest },
  ref,
) {
  const cls = ["xl-input", mono && "xl-input--mono", small && "xl-input--sm", auto && "xl-input--auto", className]
    .filter(Boolean)
    .join(" ");
  return <input {...rest} ref={ref} className={cls} spellCheck={mono ? false : undefined} />;
});

export const Textarea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement> & { mono?: boolean }
>(function Textarea({ mono, className, ...rest }, ref) {
  const cls = ["xl-input", mono && "xl-input--mono", className].filter(Boolean).join(" ");
  return <textarea {...rest} ref={ref} className={cls} spellCheck={false} />;
});

export const Select = React.forwardRef<HTMLSelectElement, React.SelectHTMLAttributes<HTMLSelectElement> & { small?: boolean; auto?: boolean }>(
  function Select({ small, auto, className, children, ...rest }, ref) {
    const cls = ["xl-input", small && "xl-input--sm", auto && "xl-input--auto", className].filter(Boolean).join(" ");
    return (
      <select {...rest} ref={ref} className={cls}>
        {children}
      </select>
    );
  },
);

export function SearchInput({
  small,
  className,
  ...rest
}: Omit<InputProps, "small"> & { small?: boolean }) {
  return (
    <div className={small ? "xl-input-wrap xl-input-wrap--sm" : "xl-input-wrap"}>
      <span className="xl-input-wrap__icon">
        <Search size={small ? 13 : 14} />
      </span>
      <Input {...rest} small={small} className={className} />
    </div>
  );
}

export function Field({
  label,
  required,
  hint,
  error,
  htmlFor,
  children,
  className,
}: {
  label?: React.ReactNode;
  required?: boolean;
  hint?: React.ReactNode;
  error?: React.ReactNode;
  htmlFor?: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <label className={["xl-field", className].filter(Boolean).join(" ")} htmlFor={htmlFor}>
      {label && (
        <span className="xl-field__label">
          {label}
          {required && <em>*</em>}
        </span>
      )}
      {children}
      {error ? <span className="xl-field__error">{error}</span> : hint ? <span className="xl-field__hint">{hint}</span> : null}
    </label>
  );
}

/* ------------------------------------------------------------ 复选 / 开关 */

export const Checkbox = React.forwardRef<
  React.ElementRef<typeof CheckboxPrimitive.Root>,
  React.ComponentPropsWithoutRef<typeof CheckboxPrimitive.Root>
>(function Checkbox(props, ref) {
  return (
    <CheckboxPrimitive.Root {...props} ref={ref} className="xl-check">
      <CheckboxPrimitive.Indicator>
        <Check size={11} strokeWidth={3} color="#0a0b0d" />
      </CheckboxPrimitive.Indicator>
    </CheckboxPrimitive.Root>
  );
});

export const Switch = React.forwardRef<
  React.ElementRef<typeof SwitchPrimitive.Root>,
  React.ComponentPropsWithoutRef<typeof SwitchPrimitive.Root>
>(function Switch(props, ref) {
  return (
    <SwitchPrimitive.Root {...props} ref={ref} className="xl-switch">
      <SwitchPrimitive.Thumb className="xl-switch__thumb" />
    </SwitchPrimitive.Root>
  );
});

/* ------------------------------------------------------------------ 表格 */

export interface Column<T> {
  key: string;
  title: React.ReactNode;
  width?: number | string;
  align?: "left" | "right" | "center";
  mono?: boolean;
  wrap?: boolean;
  sortable?: boolean;
  render?: (row: T) => React.ReactNode;
}

export interface SortState {
  key: string;
  dir: "asc" | "desc";
}

export interface TableProps<T> {
  columns: Array<Column<T>>;
  rows: T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  loading?: boolean;
  /** 首次加载时用骨架屏，之后刷新不遮挡内容 */
  skeletonRows?: number;
  empty?: React.ReactNode;
  error?: string | null;
  onRetry?: () => void;
  sort?: SortState | null;
  onSort?: (next: SortState) => void;
  selected?: ReadonlySet<string>;
  onToggleRow?: (key: string) => void;
  onSelectAll?: (checked: boolean) => void;
  /** 放在面板里时去掉自带的边框 */
  bare?: boolean;
}

export function LinkCell({ children, onClick }: { children: React.ReactNode; onClick?: () => void }) {
  return (
    <span
      className="xl-table__cell-link"
      role={onClick ? "button" : undefined}
      onClick={(event) => {
        event.stopPropagation();
        onClick?.();
      }}
    >
      {children}
    </span>
  );
}

export function Table<T>({
  columns,
  rows,
  rowKey,
  onRowClick,
  loading = false,
  skeletonRows = 6,
  empty,
  error,
  onRetry,
  sort,
  onSort,
  selected,
  onToggleRow,
  onSelectAll,
  bare = false,
}: TableProps<T>) {
  const selectable = Boolean(selected && onToggleRow);
  const allChecked = selectable && rows.length > 0 && rows.every((row) => selected!.has(rowKey(row)));
  const someChecked = selectable && rows.some((row) => selected!.has(rowKey(row)));

  function toggleSort(col: Column<T>) {
    if (!onSort) return;
    const next: SortState = sort?.key === col.key && sort.dir === "asc" ? { key: col.key, dir: "desc" } : { key: col.key, dir: "asc" };
    onSort(next);
  }

  return (
    <div className={bare ? "xl-table-wrap xl-table-wrap--bare" : "xl-table-wrap"}>
      <table className="xl-table">
        <colgroup>
          {selectable && <col style={{ width: 38 }} />}
          {columns.map((col) => (col.width ? <col key={col.key} style={{ width: col.width }} /> : null))}
        </colgroup>
        <thead>
          <tr>
            {selectable && (
              <th>
                <Checkbox
                  checked={allChecked ? true : someChecked ? "indeterminate" : false}
                  onCheckedChange={(value) => onSelectAll?.(value === true)}
                  aria-label="全选当前页"
                />
              </th>
            )}
            {columns.map((col) => {
              const sorted = sort?.key === col.key;
              return (
                <th
                  key={col.key}
                  className={[
                    col.align === "right" && "num",
                    col.align === "center" && "center",
                    col.sortable && onSort && "is-sortable",
                    sorted && "is-sorted",
                  ]
                    .filter(Boolean)
                    .join(" ")}
                  aria-sort={sorted ? (sort!.dir === "asc" ? "ascending" : "descending") : undefined}
                  onClick={col.sortable ? () => toggleSort(col) : undefined}
                >
                  {col.title}
                  {sorted && <span className="u-dim"> {sort!.dir === "asc" ? "↑" : "↓"}</span>}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {loading &&
            rows.length === 0 &&
            Array.from({ length: skeletonRows }, (_, index) => (
              <tr key={`s-${index}`}>
                {Array.from({ length: columns.length + (selectable ? 1 : 0) }, (_, cell) => (
                  <td key={cell}>
                    <div className="xl-skeleton" style={{ height: 12, width: `${[72, 46, 58, 88, 36, 64][cell % 6]}%` }} />
                  </td>
                ))}
              </tr>
            ))}
          {!loading &&
            rows.map((row) => {
              const key = rowKey(row);
              const picked = selected?.has(key);
              return (
                <tr
                  key={key}
                  className={[onRowClick && "is-clickable", picked && "is-selected"].filter(Boolean).join(" ")}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                >
                  {selectable && (
                    <td onClick={(event) => event.stopPropagation()}>
                      <Checkbox checked={picked || false} onCheckedChange={() => onToggleRow?.(key)} aria-label="选择此行" />
                    </td>
                  )}
                  {columns.map((col) => (
                    <td key={col.key} className={[col.align === "right" && "num", col.align === "center" && "center", col.mono && "mono", col.wrap && "wrap"].filter(Boolean).join(" ")}>
                      {col.render ? col.render(row) : String((row as Record<string, unknown>)[col.key] ?? "—")}
                    </td>
                  ))}
                </tr>
              );
            })}
        </tbody>
      </table>
      {!loading && error && (
        <div className="xl-error">
          <span>{error}</span>
          {onRetry && (
            <Button size="sm" onClick={onRetry}>
              重试
            </Button>
          )}
        </div>
      )}
      {!loading && !error && rows.length === 0 && <div className="xl-empty">{empty ?? "暂无数据"}</div>}
    </div>
  );
}

/* ------------------------------------------------------------------ 分页 */

export function Pager({
  page,
  size,
  total,
  onPageChange,
  onSizeChange,
  sizes = [10, 20, 50, 100],
}: {
  page: number;
  size: number;
  total: number;
  onPageChange: (page: number) => void;
  onSizeChange?: (size: number) => void;
  sizes?: number[];
}) {
  const pages = Math.max(1, Math.ceil(total / Math.max(size, 1)));
  const [draft, setDraft] = React.useState("");
  React.useEffect(() => setDraft(""), [page]);

  function commit() {
    const value = Number.parseInt(draft, 10);
    if (Number.isFinite(value) && value >= 1 && value <= pages && value !== page) onPageChange(value);
    else setDraft("");
  }

  return (
    <div className="xl-pager">
      <span className="u-num">共 {total.toLocaleString("zh-CN")} 条</span>
      <span className="u-grow" />
      {onSizeChange && (
        <select className="xl-input xl-input--sm xl-input--auto" value={size} onChange={(event) => onSizeChange(Number(event.target.value))} aria-label="每页条数">
          {sizes.map((value) => (
            <option key={value} value={value}>
              每页 {value} 条
            </option>
          ))}
        </select>
      )}
      <button className="xl-btn xl-btn--sm xl-btn--icon" disabled={page <= 1} onClick={() => onPageChange(page - 1)} aria-label="上一页">
        <ChevronLeft size={14} />
      </button>
      <span className="xl-pager__page">
        <input
          value={draft || String(page)}
          onChange={(event) => setDraft(event.target.value)}
          onBlur={commit}
          onKeyDown={(event) => {
            if (event.key === "Enter") commit();
          }}
          aria-label="页码"
        />
        <span>/ {pages.toLocaleString("zh-CN")}</span>
      </span>
      <button className="xl-btn xl-btn--sm xl-btn--icon" disabled={page >= pages} onClick={() => onPageChange(page + 1)} aria-label="下一页">
        <ChevronRight size={14} />
      </button>
    </div>
  );
}

/* ------------------------------------------------------------ 抽屉 / 对话框 */

export function Drawer({
  open,
  onOpenChange,
  title,
  description,
  footer,
  size = "md",
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: React.ReactNode;
  description?: React.ReactNode;
  footer?: React.ReactNode;
  size?: "sm" | "md" | "lg" | "xl";
  children: React.ReactNode;
}) {
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="xl-overlay" />
        <DialogPrimitive.Content className={`xl-drawer xl-drawer--${size}`} aria-describedby={undefined}>
          <div className="xl-drawer__head">
            <DialogPrimitive.Title className="xl-drawer__title">{title}</DialogPrimitive.Title>
            {description && <span className="u-muted u-truncate">{description}</span>}
            <span className="u-grow" />
            <DialogPrimitive.Close asChild>
              <button className="xl-btn xl-btn--ghost xl-btn--icon" aria-label="关闭">
                <X size={16} />
              </button>
            </DialogPrimitive.Close>
          </div>
          <div className="xl-drawer__body">{children}</div>
          {footer && <div className="xl-drawer__foot">{footer}</div>}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  children,
  confirmText = "确认",
  cancelText = "取消",
  danger = false,
  loading = false,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: React.ReactNode;
  children?: React.ReactNode;
  confirmText?: string;
  cancelText?: string;
  danger?: boolean;
  loading?: boolean;
  onConfirm: () => void;
}) {
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="xl-overlay" />
        <DialogPrimitive.Content className="xl-dialog" aria-describedby={undefined}>
          <DialogPrimitive.Title className="xl-dialog__title">{title}</DialogPrimitive.Title>
          {children && <DialogPrimitive.Description className="xl-dialog__text">{children}</DialogPrimitive.Description>}
          <div className="xl-dialog__actions">
            <DialogPrimitive.Close asChild>
              <Button variant="ghost">{cancelText}</Button>
            </DialogPrimitive.Close>
            <Button variant={danger ? "danger" : "primary"} loading={loading} onClick={onConfirm}>
              {confirmText}
            </Button>
          </div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

/* ------------------------------------------------------------------ 页签 */

export const Tabs = TabsPrimitive.Root;
export const TabPanel = TabsPrimitive.Content;

export function Tab({ value, label, count }: { value: string; label: React.ReactNode; count?: number }) {
  return (
    <TabsPrimitive.Trigger value={value} className="xl-tabs__tab">
      {label}
      {typeof count === "number" && <span className="xl-tabs__count">{count.toLocaleString("zh-CN")}</span>}
    </TabsPrimitive.Trigger>
  );
}

/* ------------------------------------------------------------------ 提示 */

type ToastTone = "ok" | "error" | "info";
interface ToastItem {
  id: number;
  tone: ToastTone;
  text: string;
}

const ToastContext = React.createContext<(text: string, tone?: ToastTone) => void>(() => undefined);

export function useToast() {
  return React.useContext(ToastContext);
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = React.useState<ToastItem[]>([]);
  const counter = React.useRef(0);

  const push = React.useCallback((text: string, tone: ToastTone = "info") => {
    const id = ++counter.current;
    setItems((list) => [...list.slice(-4), { id, tone, text }]);
    window.setTimeout(() => setItems((list) => list.filter((item) => item.id !== id)), tone === "error" ? 7000 : 3800);
  }, []);

  return (
    <ToastContext.Provider value={push}>
      {children}
      <div className="xl-toaster" role="region" aria-label="通知">
        {items.map((item) => (
          <div key={item.id} className={`xl-toast xl-toast--${item.tone}`} role="status">
            <span>{item.text}</span>
            <button className="xl-toast__close" onClick={() => setItems((list) => list.filter((one) => one.id !== item.id))} aria-label="关闭">
              <X size={13} />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

/* -------------------------------------------------------- 状态 / 标签 / 杂项 */

export type DotTone = "jade" | "amber" | "rose" | "azure" | "dim";

export function StatusDot({ tone, pulse = false, children }: { tone: DotTone; pulse?: boolean; children: React.ReactNode }) {
  return (
    <span className={`xl-dot xl-dot--${tone}${pulse ? " xl-dot--pulse" : ""}`}>
      <span className="xl-dot__label">{children}</span>
    </span>
  );
}

const SEV_COLOR: Record<string, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  info: "var(--sev-info)",
};

export function Severity({ level, score }: { level: string; score?: number | null }) {
  const key = String(level || "info").toLowerCase();
  return (
    <span className="xl-sev" style={{ ["--sev-color" as string]: SEV_COLOR[key] ?? SEV_COLOR.info }}>
      {key === "info" ? "信息" : key}
      {typeof score === "number" && <span className="xl-sev__score">{score}</span>}
    </span>
  );
}

export function Tag({ children, title }: { children: React.ReactNode; title?: string }) {
  return (
    <span className="xl-tag" title={title}>
      {children}
    </span>
  );
}

export function Kbd({ children }: { children: React.ReactNode }) {
  return <kbd className="xl-kbd">{children}</kbd>;
}

export function Empty({ children, action }: { children?: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div className="xl-empty">
      <span>{children ?? "暂无数据"}</span>
      {action && <div className="xl-empty__action">{action}</div>}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="xl-error">
      <span>{message}</span>
      {onRetry && (
        <Button size="sm" onClick={onRetry}>
          重试
        </Button>
      )}
    </div>
  );
}

export function Panel({ title, extra, children, className, body = true }: { title?: React.ReactNode; extra?: React.ReactNode; children: React.ReactNode; className?: string; body?: boolean }) {
  return (
    <section className={["xl-panel", className].filter(Boolean).join(" ")}>
      {(title || extra) && (
        <header className="xl-panel__head">
          <h2 className="xl-panel__title">{title}</h2>
          {extra}
        </header>
      )}
      {body ? <div className="xl-panel__body">{children}</div> : children}
    </section>
    );
}

export function Section({ title, children }: { title?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="xl-section">
      {title && <div className="xl-section__title">{title}</div>}
      {children}
    </div>
  );
}

export function KeyValue({ items }: { items: Array<[React.ReactNode, React.ReactNode]> }) {
  return (
    <dl className="xl-kv">
      {items.map(([term, description], index) => (
        <React.Fragment key={index}>
          <dt>{term}</dt>
          <dd>{description ?? "—"}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}

export function CopyButton({ value, label = "复制" }: { value: string; label?: string }) {
  const [done, setDone] = React.useState(false);
  return (
    <button
      className="xl-btn xl-btn--ghost xl-btn--sm"
      style={{ height: 22, padding: "0 6px" }}
      onClick={async (event) => {
        event.stopPropagation();
        try {
          await navigator.clipboard.writeText(value);
        } catch {
          /* 剪贴板不可用时静默：按钮只是辅助入口 */
        }
        setDone(true);
        window.setTimeout(() => setDone(false), 1200);
      }}
    >
      {done ? <Check size={12} /> : null}
      {done ? "已复制" : label}
    </button>
  );
}

export function SecretText({ value, maskedDefault = true }: { value: string; maskedDefault?: boolean }) {
  const [hidden, setHidden] = React.useState(maskedDefault);
  const text = value || "";
  const shown = hidden && text.length > 8 ? `${text.slice(0, 4)}${"•".repeat(Math.min(text.length - 8, 12))}${text.slice(-4)}` : text;
  return (
    <span className="u-row" style={{ gap: 6 }}>
      <span className="u-mono u-truncate">{value ? shown : "未配置"}</span>
      {value && (
        <button className="xl-btn xl-btn--ghost xl-btn--sm xl-btn--icon" style={{ height: 22, width: 22 }} onClick={() => setHidden((v) => !v)} aria-label={hidden ? "显示敏感值" : "隐藏敏感值"}>
          {hidden ? <Eye size={13} /> : <EyeOff size={13} />}
        </button>
      )}
    </span>
  );
}

/* ------------------------------------------------------------ 页面级零件 */

export function PageHead({ title, sub, actions }: { title: React.ReactNode; sub?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="xl-page__head">
      <div style={{ minWidth: 0 }}>
        <h1 className="xl-page__title">{title}</h1>
        {sub && <div className="xl-page__sub">{sub}</div>}
      </div>
      {actions && <div className="xl-toolbar">{actions}</div>}
    </div>
  );
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
  label,
}: {
  value: T;
  options: Array<{ key: T; label: React.ReactNode }>;
  onChange: (value: T) => void;
  label?: string;
}) {
  return (
    <div className="seg" role="tablist" aria-label={label}>
      {options.map((option) => (
        <button
          key={option.key}
          type="button"
          role="tab"
          aria-selected={option.key === value}
          className={`seg__btn${option.key === value ? " is-active" : ""}`}
          onClick={() => onChange(option.key)}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function Spinner({ large = false }: { large?: boolean }) {
  return <span className={`xl-spinner${large ? " xl-spinner--lg" : ""}`} aria-label="加载中" />;
}

/** 用路由切换的页签栏：每一项是一个链接 */
export function TabNav<T extends string>({
  items,
  current,
  onPick,
  label,
}: {
  items: Array<{ key: T; label: React.ReactNode; count?: number }>;
  current: T;
  onPick: (key: T) => void;
  label?: string;
}) {
  return (
    <nav className="xl-tabs" aria-label={label}>
      {items.map((item) => (
        <button
          key={item.key}
          type="button"
          role="tab"
          aria-selected={item.key === current}
          className={`xl-tabs__tab${item.key === current ? " is-active" : ""}`}
          onClick={() => onPick(item.key)}
        >
          {item.label}
          {typeof item.count === "number" && <span className="xl-tabs__count">{item.count.toLocaleString("zh-CN")}</span>}
        </button>
      ))}
    </nav>
  );
}

/* ------------------------------------------------------------ 开关行 / 输入对话框 */

export function SwitchGroup({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="sw-group">
      <div className="sw-group__title">{title}</div>
      <div className="sw-grid">{children}</div>
    </div>
  );
}

export function SwitchRow({
  label,
  hint,
  checked,
  onCheckedChange,
  disabled,
}: {
  label: React.ReactNode;
  hint?: React.ReactNode;
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <label className="sw-item">
      <span>
        {label}
        {hint && <span className="sw-item__hint">{hint}</span>}
      </span>
      <Switch checked={checked} onCheckedChange={onCheckedChange} disabled={disabled} />
    </label>
  );
}

/** 只要一个文本输入的小对话框（克隆时起名、新建分组等） */
export function PromptDialog({
  open,
  onOpenChange,
  title,
  label,
  initial = "",
  submitText = "确定",
  onSubmit,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: React.ReactNode;
  label: string;
  initial?: string;
  submitText?: string;
  /** 返回 Promise 时按钮显示加载状态；抛错则对话框保持打开 */
  onSubmit: (value: string) => Promise<unknown> | unknown;
  children?: React.ReactNode;
}) {
  const [value, setValue] = React.useState(initial);
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => {
    if (open) {
      setValue(initial);
      setBusy(false);
    }
  }, [open, initial]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (busy || !value.trim()) return;
    setBusy(true);
    try {
      await onSubmit(value.trim());
      onOpenChange(false);
    } catch {
      // 失败提示由调用方的 action 弹出
    } finally {
      setBusy(false);
    }
  }

  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="xl-overlay" />
        <DialogPrimitive.Content className="xl-dialog" aria-describedby={undefined}>
          <DialogPrimitive.Title className="xl-dialog__title">{title}</DialogPrimitive.Title>
          <form onSubmit={submit}>
            <Field label={label} htmlFor="xl-prompt-input" className="pw-form">
              <Input id="xl-prompt-input" value={value} onChange={(event) => setValue(event.target.value)} autoFocus />
              {children}
            </Field>
            <div className="xl-dialog__actions">
              <DialogPrimitive.Close asChild>
                <Button variant="ghost">取消</Button>
              </DialogPrimitive.Close>
              <Button variant="primary" type="submit" loading={busy} disabled={!value.trim()}>
                {submitText}
              </Button>
            </div>
          </form>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
