/**
 * 记录详情抽屉。
 * 后端没有按 ID 取单条的接口，详情只能用列表返回的那一行数据渲染：
 * 先列出界面关心的字段，其余字段折叠在「其他字段」里，最后是原始 JSON。
 */
import type { ReactNode } from "react";
import { Drawer, KeyValue } from "../../ui";

export interface FieldSpec {
  /** 支持点号路径，例如 cert.subject_dn */
  key: string;
  label: string;
  mono?: boolean;
  render?: (value: unknown, row: Record<string, unknown>) => ReactNode;
}

function readPath(row: Record<string, unknown>, path: string): unknown {
  let current: unknown = row;
  for (const part of path.split(".")) {
    if (current === null || typeof current !== "object") return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

function isEmpty(value: unknown): boolean {
  if (value === null || value === undefined || value === "") return true;
  if (Array.isArray(value) && value.length === 0) return true;
  return false;
}

function text(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) {
    return value.every((item) => ["string", "number"].includes(typeof item)) ? value.join("、") : value.map((item) => JSON.stringify(item)).join("\n");
  }
  return JSON.stringify(value, null, 2);
}

export function RecordDrawer({
  open,
  onOpenChange,
  title,
  subtitle,
  record,
  fields,
  size = "md",
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  subtitle?: ReactNode;
  record: Record<string, unknown> | null;
  fields: FieldSpec[];
  size?: "sm" | "md" | "lg" | "xl";
  /** 放在最前面的内容，例如站点截图 */
  children?: ReactNode;
}) {
  const row = record ?? null;
  const shown = fields.filter((field) => !isEmpty(readPath(row ?? {}, field.key)));
  const known = new Set(fields.map((field) => field.key.split(".")[0]));
  const rest = row
    ? Object.keys(row).filter((key) => !known.has(key) && key !== "_id" && !isEmpty(row[key]) && typeof row[key] !== "object")
    : [];

  return (
    <Drawer open={open} onOpenChange={onOpenChange} title={title} description={subtitle} size={size}>
      {children}
      {row && row._id !== undefined && row._id !== null && (
        <div className="rec-id">
          <span className="u-mono">{String(row._id)}</span>
        </div>
      )}
      {row && shown.length > 0 && (
        <KeyValue
          items={shown.map((field) => {
            const value = readPath(row, field.key);
            return [field.label, field.render ? field.render(value, row) : <span className={field.mono ? "u-mono" : undefined}>{text(value)}</span>];
          })}
        />
      )}
      {rest.length > 0 && (
        <details className="adv">
          <summary>其他 {rest.length} 个字段</summary>
          <KeyValue
            items={rest.map((key) => [
              <span className="u-mono">{key}</span>,
              <span className="u-mono" style={{ whiteSpace: "pre-wrap" }}>
                {text(row?.[key])}
              </span>,
            ])}
          />
        </details>
      )}
      {row && (
        <details className="adv">
          <summary>原始 JSON</summary>
          <pre className="pre">{JSON.stringify(row, null, 2)}</pre>
        </details>
      )}
    </Drawer>
  );
}
