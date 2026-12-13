/** 与界面状态相关的小 hooks：URL 同步、防抖、本地存储、页面标题。 */
import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";

/** 延迟跟随值，用于搜索框输入后再发请求 */
export function useDebounced<T>(value: T, delay = 300): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), delay);
    return () => window.clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}

export type UrlState = Record<string, string | number | null | undefined>;

/** 把筛选条件同步到地址栏：刷新、分享链接、前进后退都能还原现场 */
export function useUrlState(): [Record<string, string>, (patch: UrlState, mode?: "replace" | "push") => void] {
  const [searchParams, setSearchParams] = useSearchParams();
  const patch = useCallback(
    (changes: UrlState, mode: "replace" | "push" = "replace") => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [key, value] of Object.entries(changes)) {
            if (value === null || value === undefined || value === "") next.delete(key);
            else next.set(key, String(value));
          }
          return next;
        },
        { replace: mode === "replace" },
      );
    },
    [setSearchParams],
  );
  return [Object.fromEntries(searchParams.entries()), patch];
}

export function readUrlState(state: Record<string, string>, key: string, fallback: string): string {
  return state[key] ?? fallback;
}

export function readUrlInt(state: Record<string, string>, key: string, fallback: number): number {
  const raw = state[key];
  if (raw === undefined) return fallback;
  const value = Number.parseInt(raw, 10);
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

export function useLocalStorage<T>(key: string, initial: T): [T, (value: T | ((prev: T) => T)) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      const raw = localStorage.getItem(key);
      return raw === null ? initial : (JSON.parse(raw) as T);
    } catch {
      return initial;
    }
  });
  const set = useCallback(
    (next: T | ((prev: T) => T)) => {
      setValue((prev) => {
        const resolved = typeof next === "function" ? (next as (p: T) => T)(prev) : next;
        try {
          localStorage.setItem(key, JSON.stringify(resolved));
        } catch {
          /* 隐私模式下写不进去，不影响本次使用 */
        }
        return resolved;
      });
    },
    [key],
  );
  return [value, set];
}

/**
 * 搜索框：输入即时反映在框里，停顿后再写回地址栏并发请求；
 * 地址栏被外部改动（后退、分享链接）时反向同步到输入框。
 */
export function useUrlKeyword(key: string, delay = 350): [string, (value: string) => void, string] {
  const [url, setUrl] = useUrlState();
  const inUrl = url[key] ?? "";
  const [text, setText] = useState(inUrl);
  const debounced = useDebounced(text, delay);

  useEffect(() => {
    if (debounced !== inUrl) setUrl({ [key]: debounced || null, page: null });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debounced]);

  useEffect(() => {
    // 输入框正在输入时以输入框为准，避免每个字符被地址栏的旧值覆盖
    if (inUrl !== debounced && inUrl !== text) setText(inUrl);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [inUrl]);

  return [text, setText, inUrl];
}

/** 读取最新的值而不引起重渲染（给事件回调用） */
export function useLatest<T>(value: T) {
  const ref = useRef(value);
  ref.current = value;
  return ref;
}

let titleBase = "玄览";

export function usePageTitle(title?: string) {
  useEffect(() => {
    if (!title) return;
    document.title = `${title} · ${titleBase}`;
    return () => {
      document.title = titleBase;
    };
  }, [title]);
}
