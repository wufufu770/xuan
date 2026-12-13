/** 展示用格式化：全部纯函数，不依赖时区配置以外的运行环境。 */

const pad = (n: number) => String(n).padStart(2, "0");

export function fmtNum(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
  return Number(value).toLocaleString("zh-CN");
}

/** 紧凑计数：12.4 万 / 1.2 亿 */
export function fmtCompact(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  if (Math.abs(value) < 10000) return fmtNum(value);
  if (Math.abs(value) < 100000000) return `${(value / 10000).toFixed(value % 10000 === 0 ? 0 : 1)} 万`;
  return `${(value / 100000000).toFixed(2)} 亿`;
}

export function fmtBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = Number(bytes);
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return `${value >= 100 || i === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[i]}`;
}

/** "2026-11-24 17:14:29" / ISO 串 / Date → 原样日期时间（后端已经是本地时间字符串） */
export function fmtDate(value: string | Date | null | undefined): string {
  if (!value) return "—";
  if (value instanceof Date) return fmtDate(value.toISOString());
  const text = String(value);
  // 形如 2026-11-24T09:14:29.000+00:00 的 ISO 串按本地时区显示
  if (/^\d{4}-\d{2}-\d{2}T/.test(text)) {
    const d = new Date(text);
    if (Number.isNaN(d.getTime())) return text;
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
  return text.replace("T", " ").replace(/\.\d+.*$/, "").slice(0, 19);
}

export function fmtDateOnly(value: string | Date | null | undefined): string {
  return fmtDate(value).slice(0, 10);
}

/** 相对时间：3 分钟前 / 2 小时前 / 5 天前 */
export function fmtRelative(value: string | Date | null | undefined, now = Date.now()): string {
  if (!value) return "—";
  const text = String(value);
  const time = /^\d{4}-\d{2}-\d{2}T/.test(text) ? new Date(text).getTime() : new Date(text.replace(" ", "T")).getTime();
  if (Number.isNaN(time)) return "—";
  const diff = Math.max(0, now - time) / 1000;
  if (diff < 45) return "刚刚";
  if (diff < 3600) return `${Math.round(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.round(diff / 3600)} 小时前`;
  if (diff < 86400 * 30) return `${Math.round(diff / 86400)} 天前`;
  return fmtDateOnly(text);
}

/** 秒数 → 2h 14m / 3m 05s / 42s */
export function fmtDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds))) return "—";
  const s = Math.max(0, Math.round(Number(seconds)));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h > 0) return `${h}h ${pad(m)}m`;
  if (m > 0) return `${m}m ${pad(r)}s`;
  return `${r}s`;
}

/** 百分比，分母为 0 时返回 0% */
export function fmtPercent(part: number | null | undefined, total: number | null | undefined, digits = 1): string {
  if (!part || !total) return "0%";
  return `${((Number(part) / Number(total)) * 100).toFixed(digits)}%`;
}

export function shortId(value: string | null | undefined, head = 8): string {
  if (!value) return "—";
  return value.length > head + 4 ? `${value.slice(0, head)}…${value.slice(-4)}` : value;
}

/** 凭证脱敏展示：保留首尾各 4 位 */
export function maskSecret(value: string | null | undefined): string {
  if (!value) return "未配置";
  if (value.length <= 8) return "••••";
  return `${value.slice(0, 4)}${"•".repeat(Math.min(value.length - 8, 12))}${value.slice(-4)}`;
}

/** 对象 ID 的 mongo 时间戳（前 4 字节）→ 日期，用于没有显式时间字段的记录 */
export function idTime(value: string | null | undefined): string | null {
  if (!value || !/^[0-9a-f]{24}$/i.test(value)) return null;
  const seconds = parseInt(value.slice(0, 8), 16) * 1000;
  return fmtDate(new Date(seconds));
}

export function hostOf(url: string | null | undefined): string {
  if (!url) return "—";
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}
