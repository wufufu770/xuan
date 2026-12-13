/**
 * 顶栏的运行中任务指示。
 * 任务列表没有「运行中」这个筛选值（运行中的任务 status 存的是阶段名），
 * 所以这里取统计接口的 running_tasks；与仪表盘共用同一份缓存。
 */
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { http } from "../lib/api";
import type { Summary } from "../lib/types";

export const SUMMARY_PATH = "/api/stats/summary/";

export function useSummary(refetchInterval: number | false = false) {
  return useQuery({
    queryKey: ["summary"],
    queryFn: ({ signal }) => http.get<Summary>(SUMMARY_PATH, undefined, signal),
    refetchInterval,
    retry: false,
  });
}

export function LiveTasks() {
  const { data } = useQuery({
    queryKey: ["summary"],
    queryFn: ({ signal }) => http.get<Summary>(SUMMARY_PATH, undefined, signal),
    refetchInterval: 60_000,
    retry: false,
  });
  const count = data?.running_tasks ?? 0;
  if (count === 0) return null;
  return (
    <Link className="live" to="/tasks?status=running" title="查看运行中的任务">
      <span className="xl-dot xl-dot--jade xl-dot--pulse" aria-hidden />
      <span>
        <span className="u-num">{count}</span> 个任务运行中
      </span>
    </Link>
  );
}
