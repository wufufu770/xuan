/**
 * 列表页状态：页码、每页条数、搜索词、附加筛选。
 * 给了 urlKey 时同步到地址栏（键名加前缀，互不干扰，刷新和分享链接可还原）；
 * 不给时只是组件内部状态（例如抽屉里、详情页里的子表）。
 */
import { useCallback, useState } from "react";
import { readUrlInt, readUrlState, useDebounced, useUrlState, type UrlState } from "./hooks";

export type Extra = Record<string, string>;

export interface ListState {
  /** 是否同步到了地址栏（决定要不要显示每页条数切换） */
  persisted: boolean;
  page: number;
  size: number;
  /** 搜索框的即时内容 */
  keywordInput: string;
  setKeywordInput: (value: string) => void;
  /** 停顿输入后的搜索词，用它发请求 */
  keyword: string;
  /** 附加筛选，键为 query 参数名 */
  extra: Extra;
  setExtra: (patch: UrlState) => void;
  setPage: (page: number) => void;
  setSize: (size: number) => void;
}

function strip(values: UrlState): Extra {
  const out: Extra = {};
  for (const [key, value] of Object.entries(values)) {
    if (value !== null && value !== undefined && value !== "") out[key] = String(value);
  }
  return out;
}

export function useListState(options: { urlKey?: string; defaultSize?: number } = {}): ListState {
  const { urlKey, defaultSize = 20 } = options;
  const [url, setUrl] = useUrlState();
  const [localPage, setLocalPage] = useState(1);
  const [localKeyword, setLocalKeyword] = useState("");
  const [localExtra, setLocalExtra] = useState<Extra>({});

  const prefix = urlKey ? `${urlKey}_` : "";
  const urlPage = readUrlInt(url, `${prefix}page`, 1);
  const urlSize = readUrlInt(url, `${prefix}size`, defaultSize);
  const page = urlKey ? urlPage : localPage;
  const size = urlKey ? urlSize : defaultSize;
  const keywordInput = urlKey ? readUrlState(url, `${prefix}q`, "") : localKeyword;
  const extra = urlKey
    ? strip(
        Object.fromEntries(
          Object.entries(url).filter(([key]) => key.startsWith(prefix) && !["page", "size", "q"].includes(key.slice(prefix.length))),
        ),
      )
    : localExtra;

  const keyword = useDebounced(keywordInput, 350);

  const setKeywordInput = useCallback(
    (value: string) => {
      if (urlKey) setUrl({ [`${prefix}q`]: value || null, [`${prefix}page`]: null });
      else setLocalKeyword(value);
    },
    [urlKey, prefix, setUrl],
  );

  const setExtra = useCallback(
    (patch: UrlState) => {
      if (urlKey) {
        const changes: UrlState = { [`${prefix}page`]: null };
        for (const [key, value] of Object.entries(patch)) changes[`${prefix}${key}`] = value;
        setUrl(changes);
      } else {
        setLocalExtra((prev) => {
          const next = { ...prev };
          for (const [key, value] of Object.entries(patch)) {
            if (value === null || value === undefined || value === "") delete next[key];
            else next[key] = String(value);
          }
          return next;
        });
        setLocalPage(1);
      }
    },
    [urlKey, prefix, setUrl],
  );

  const setPage = useCallback(
    (next: number) => {
      if (urlKey) setUrl({ [`${prefix}page`]: next > 1 ? next : null }, "push");
      else setLocalPage(next);
    },
    [urlKey, prefix, setUrl],
  );

  const setSize = useCallback(
    (next: number) => {
      if (urlKey) setUrl({ [`${prefix}size`]: next !== defaultSize ? next : null, [`${prefix}page`]: null });
    },
    [urlKey, prefix, defaultSize, setUrl],
  );

  return { persisted: Boolean(urlKey), page, size, keywordInput, setKeywordInput, keyword, extra, setExtra, setPage, setSize };
}
