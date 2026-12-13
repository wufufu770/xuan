/**
 * 列表查询与写操作的 React Query 封装。
 * 列表接口统一走 {@link useList}：翻页/改筛选条件时保留上一页数据，避免表格闪空。
 */
import { useCallback } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, errorMessage, http, type Page, type Query } from "./api";
import { useToast } from "../ui";

export interface ListParams {
  page: number;
  size: number;
  /** 后端 order 语法，例如 "-update_time" */
  order?: string;
  /** 字段筛选，直接作为 query 参数 */
  filter: Query;
}

function listQueryKey(path: string, params: ListParams) {
  return ["list", path, params.page, params.size, params.order ?? "", params.filter] as const;
}

export function useList<T>(path: string, params: ListParams, options: { refetchInterval?: number | false; enabled?: boolean } = {}) {
  const query = useQuery({
    queryKey: listQueryKey(path, params),
    queryFn: ({ signal }) =>
      http.get<Page<T>>(path, { ...params.filter, page: params.page, size: params.size, order: params.order || undefined }, signal),
    placeholderData: keepPreviousData,
    refetchOnWindowFocus: false,
    refetchInterval: options.refetchInterval ?? false,
    enabled: options.enabled ?? true,
  });
  const data = query.data;
  return {
    items: data?.items ?? [],
    total: data?.total ?? 0,
    size: data?.size ?? params.size,
    /** 首次加载且没有任何数据 */
    isLoading: query.isPending,
    /** 正在请求（含后台刷新） */
    isFetching: query.isFetching,
    error: query.error ? errorMessage(query.error, "加载失败") : null,
    refetch: query.refetch,
  };
}

export type ListResult<T> = ReturnType<typeof useList<T>>;

export interface ActionOptions<TVars, TResult> {
  /** 成功提示；传 null 表示不提示 */
  success?: string | ((result: TResult, variables: TVars) => string) | null;
  error?: string;
  onSuccess?: (result: TResult, variables: TVars) => void;
  onError?: (error: unknown) => void;
}

export interface ActionApi<TVars, TResult> {
  run: (vars: TVars) => Promise<TResult>;
  runQuiet: (vars: TVars) => void;
  loading: boolean;
}

/** 没有入参的写操作：直接 run() */
export interface NoArgActionApi<TResult> {
  run: () => Promise<TResult>;
  runQuiet: () => void;
  loading: boolean;
}

/** 写操作：统一成功提示与报错，调用方只关心业务 */
export function useAction<TResult>(action: () => Promise<TResult>, options?: ActionOptions<void, TResult>): NoArgActionApi<TResult>;
export function useAction<TVars, TResult>(
  action: (vars: TVars) => Promise<TResult>,
  options?: ActionOptions<TVars, TResult>,
): ActionApi<TVars, TResult>;
export function useAction<TVars, TResult>(
  action: (vars: TVars) => Promise<TResult>,
  options: ActionOptions<TVars, TResult> = {},
): ActionApi<TVars, TResult> {
  const toast = useToast();
  const mutation = useMutation({
    mutationFn: action,
    onSuccess: (result, variables) => {
      const text =
        typeof options.success === "function" ? options.success(result, variables) : (options.success ?? "操作成功");
      if (text) toast(text, "ok");
      options.onSuccess?.(result, variables);
    },
    onError: (error) => {
      toast(errorMessage(error, options.error ?? "操作失败"), "error");
      options.onError?.(error);
    },
  });
  return {
    run: mutation.mutateAsync,
    runQuiet: mutation.mutate,
    loading: mutation.isPending,
  };
}

export type Invalidate = (path?: string) => Promise<void>;

/** 使缓存失效：传路径只刷新对应列表，不传则全部刷新 */
export function useInvalidate(): Invalidate {
  const queryClient = useQueryClient();
  return useCallback(
    async (path?: string) => {
      if (path) await queryClient.invalidateQueries({ queryKey: ["list", path] });
      else await queryClient.invalidateQueries();
    },
    [queryClient],
  );
}

export function isAuthError(error: unknown) {
  return error instanceof ApiError && (error.unauthorized || error.forbidden);
}
