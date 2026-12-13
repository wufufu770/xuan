/** 任务列表：筛选、搜索、批量停止/重跑/删除。 */
import * as React from "react";
import { Link, useNavigate } from "react-router-dom";
import { Plus, RefreshCw, RotateCcw, Square, Trash2 } from "lucide-react";
import { Button, Checkbox, ConfirmDialog, Empty, PageHead, Pager, SearchInput, Segmented, StatusDot, Table, type Column } from "../ui";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { useSummary } from "../app/LiveTasks";
import { ApiError, http } from "../lib/api";
import { readUrlInt, readUrlState, useUrlKeyword, useUrlState } from "../lib/hooks";
import { useAction, useInvalidate, useList } from "../lib/query";
import { TASK_FILTERS, isTaskActive, taskStatusView, type TaskFilter } from "../lib/task";
import type { TaskItem } from "../lib/types";
import { fmtDate, fmtDuration, fmtNum } from "../lib/format";
import { TaskCreate } from "./TaskCreate";

const TYPE_LABEL: Record<string, string> = { domain: "域名", ip: "IP", fofa: "FOFA" };
const SKIP_LABEL: Record<string, string> = { running: "运行中", not_found: "不存在", invalid_task_id: "ID 无效" };

interface DeleteResult {
  deleted: Array<{ task_id: string; mode?: string }>;
  skipped: Array<{ task_id: string; reason: string }>;
  deleted_count: number;
  skipped_count: number;
}

type Ask = { kind: "stop" | "restart" | "delete"; ids: string[] } | null;

function toTime(value: string | null | undefined): number | null {
  if (!value || value === "-") return null;
  const time = new Date(value.replace(" ", "T")).getTime();
  return Number.isFinite(time) ? time : null;
}

function secondsOf(task: TaskItem, now: number): number | null {
  const start = toTime(task.start_time);
  if (start === null) return null;
  const end = toTime(task.end_time) ?? now;
  return Math.max(0, (end - start) / 1000);
}

export default function Tasks() {
  useShellTitle("任务");
  const { canWrite } = useAuth();
  const navigate = useNavigate();
  const [url, setUrl] = useUrlState();
  const status = readUrlState(url, "status", "all") as TaskFilter;
  const page = readUrlInt(url, "page", 1);
  const size = readUrlInt(url, "size", 20);
  const [text, setText, keyword] = useUrlKeyword("q");
  const [selected, setSelected] = React.useState<Set<string>>(() => new Set());
  const [ask, setAsk] = React.useState<Ask>(null);
  const [purge, setPurge] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [now, setNow] = React.useState(() => Date.now());
  const invalidate = useInvalidate();
  const summary = useSummary(false);

  const list = useList<TaskItem>(
    "/api/task/",
    { page, size, order: "-start_time", filter: { query: keyword || undefined, status: status === "all" ? undefined : status } },
    { refetchInterval: status === "running" || status === "waiting" ? 8000 : false },
  );

  const anyActive = list.items.some((task) => isTaskActive(task.status));
  React.useEffect(() => {
    if (!anyActive) return;
    const timer = window.setInterval(() => setNow(Date.now()), 30_000);
    return () => window.clearInterval(timer);
  }, [anyActive]);

  const afterChange = () => {
    setSelected(new Set());
    void invalidate("/api/task/");
  };

  const stop = useAction(
    async (ids: string[]) => {
      if (ids.length === 1) {
        await http.get(`/api/task/stop/${ids[0]}`);
        return;
      }
      const data = await http.post<{ items?: Array<{ code: number; message?: string }> }>("/api/task/batch_stop/", { task_id: ids });
      const failed = (data?.items ?? []).filter((item) => item.code !== 200);
      if (failed.length) {
        throw new ApiError(500, `${failed.length} 个任务未能停止：${failed.map((item) => item.message).filter(Boolean).join("；")}`);
      }
    },
    { success: "已发送停止指令，扫描器进程会在几秒内退出", error: "停止失败", onSuccess: afterChange },
  );

  const restart = useAction((ids: string[]) => http.post("/api/task/restart/", { task_id: ids }), {
    success: (_result, ids) => `已提交 ${ids.length} 个新任务，原任务保留`,
    error: "重新运行失败",
    onSuccess: afterChange,
  });

  const remove = useAction(
    (vars: { ids: string[]; purge: boolean }) =>
      http.post<DeleteResult>("/api/task/delete/", { task_id: vars.ids, del_task_data: vars.purge }),
    {
      success: (result) => {
        const verb = result.deleted.some((item) => item.mode === "purged") ? "彻底删除" : "归档";
        const reasons = [...new Set(result.skipped.map((item) => SKIP_LABEL[item.reason] ?? item.reason))];
        return [`已${verb} ${result.deleted_count} 个任务`, reasons.length ? `${result.skipped_count} 个被跳过（${reasons.join("、")}）` : ""]
          .filter(Boolean)
          .join("；");
      },
      error: "删除失败",
      onSuccess: () => {
        setPurge(false);
        afterChange();
      },
    },
  );

  async function confirmAsk() {
    if (!ask || busy) return;
    setBusy(true);
    try {
      if (ask.kind === "stop") await stop.run(ask.ids);
      else if (ask.kind === "restart") await restart.run(ask.ids);
      else await remove.run({ ids: ask.ids, purge });
      setAsk(null);
    } catch {
      // 错误提示已统一弹出；对话框保持打开，由人决定是否重试
    } finally {
      setBusy(false);
    }
  }

  const picked = list.items.filter((task) => selected.has(task._id));
  const pickedActive = picked.filter((task) => isTaskActive(task.status)).map((task) => task._id);
  const pickedDone = picked.filter((task) => !isTaskActive(task.status)).map((task) => task._id);
  const running = summary.data?.running_tasks ?? 0;

  function toggle(key: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  const columns: Column<TaskItem>[] = [
    {
      key: "name",
      title: "任务名",
      render: (row) => (
        <Link to={`/tasks/${row._id}`} className="xl-table__cell-link xl-cell-main" title={row.name}>
          {row.name}
        </Link>
      ),
    },
    {
      key: "target",
      title: "目标",
      mono: true,
      render: (row) => (
        <span className="u-truncate xl-cell-main" style={{ maxWidth: 320 }} title={row.target}>
          {row.target}
        </span>
      ),
    },
    {
      key: "status",
      title: "状态",
      width: 190,
      render: (row) => {
        const view = taskStatusView(row.status);
        return (
          <StatusDot tone={view.tone} pulse={view.pulse}>
            {view.label}
          </StatusDot>
        );
      },
    },
    { key: "type", title: "类型", render: (row) => TYPE_LABEL[row.type ?? ""] ?? row.type ?? "—" },
    { key: "site", title: "站点", align: "right", render: (row) => fmtNum(row.statistic?.site_cnt ?? 0) },
    { key: "domain", title: "域名", align: "right", render: (row) => fmtNum(row.statistic?.domain_cnt ?? 0) },
    { key: "ip", title: "IP", align: "right", render: (row) => fmtNum(row.statistic?.ip_cnt ?? 0) },
    {
      key: "start_time",
      title: "开始时间",
      render: (row) => <span className="u-num u-muted">{fmtDate(row.start_time)}</span>,
    },
    {
      key: "elapsed",
      title: "耗时",
      align: "right",
      render: (row) => <span className="u-num">{fmtDuration(secondsOf(row, now))}</span>,
    },
  ];

  return (
    <div className="xl-page">
      <PageHead
        title="任务"
        sub={
          <>
            共 <b className="u-num">{fmtNum(list.total)}</b> 个任务
            {running > 0 && (
              <>
                ，<b className="u-num">{fmtNum(running)}</b> 个运行中
              </>
            )}
          </>
        }
        actions={
          canWrite ? (
            <Button variant="primary" onClick={() => setUrl({ new: "1" })}>
              <Plus size={14} /> 新建任务
            </Button>
          ) : undefined
        }
      />

      <div className="filters">
        <Segmented
          label="按状态筛选"
          value={status}
          options={TASK_FILTERS.map((item) => ({ key: item.key, label: item.label }))}
          onChange={(value) => setUrl({ status: value === "all" ? null : value, page: null })}
        />
        <SearchInput value={text} onChange={(event) => setText(event.target.value)} placeholder="搜索任务名或目标" className="w-lg" />
        <span className="u-grow" />
        {selected.size > 0 && (
          <>
            <span className="u-muted">已选 {selected.size} 项</span>
            <Button size="sm" disabled={pickedActive.length === 0} onClick={() => setAsk({ kind: "stop", ids: pickedActive })}>
              <Square size={12} /> 停止
            </Button>
            <Button size="sm" disabled={pickedDone.length === 0} onClick={() => setAsk({ kind: "restart", ids: pickedDone })}>
              <RotateCcw size={13} /> 重跑
            </Button>
            <Button size="sm" variant="danger" onClick={() => setAsk({ kind: "delete", ids: picked.map((task) => task._id) })}>
              <Trash2 size={13} /> 删除
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              取消选择
            </Button>
          </>
        )}
        <Button size="sm" variant="ghost" icon onClick={() => void list.refetch()} title="刷新" aria-label="刷新">
          <RefreshCw size={14} className={list.isFetching ? "is-spinning" : undefined} />
        </Button>
      </div>

      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        onRowClick={(row) => navigate(`/tasks/${row._id}`)}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        empty={
          canWrite ? (
            <Empty
              action={
                <Button size="sm" onClick={() => setUrl({ new: "1" })}>
                  <Plus size={13} /> 新建任务
                </Button>
              }
            >
              还没有任务
            </Empty>
          ) : (
            "还没有任务"
          )
        }
        selected={canWrite ? selected : undefined}
        onToggleRow={toggle}
        onSelectAll={(checked) =>
          setSelected((prev) => {
            const next = new Set(prev);
            for (const task of list.items) {
              if (checked) next.add(task._id);
              else next.delete(task._id);
            }
            return next;
          })
        }
      />

      <Pager
        page={page}
        size={size}
        total={list.total}
        onPageChange={(value) => setUrl({ page: value > 1 ? value : null }, "push")}
        onSizeChange={(value) => setUrl({ size: value, page: null })}
      />

      <TaskCreate open={url.new === "1"} onOpenChange={(open) => setUrl({ new: open ? "1" : null })} />

      <ConfirmDialog
        open={ask?.kind === "stop"}
        onOpenChange={(open) => !open && setAsk(null)}
        title={`停止 ${ask?.ids.length ?? 0} 个任务？`}
        confirmText="停止"
        loading={busy}
        onConfirm={confirmAsk}
      >
        运行中的扫描器进程会被终止，已完成阶段的结果会保留，任务状态变为「已停止」。
      </ConfirmDialog>

      <ConfirmDialog
        open={ask?.kind === "restart"}
        onOpenChange={(open) => !open && setAsk(null)}
        title={`重新运行 ${ask?.ids.length ?? 0} 个任务？`}
        confirmText="重新运行"
        loading={busy}
        onConfirm={confirmAsk}
      >
        按原配置新建任务，名称加「重新运行-」前缀；原任务和它的结果保留不动。
      </ConfirmDialog>

      <ConfirmDialog
        open={ask?.kind === "delete"}
        onOpenChange={(open) => {
          if (!open) {
            setAsk(null);
            setPurge(false);
          }
        }}
        title={`删除 ${ask?.ids.length ?? 0} 个任务？`}
        confirmText="删除"
        danger
        loading={busy}
        onConfirm={confirmAsk}
      >
        <div className="confirm-stack">
          <span>默认只是归档：任务从列表移除，扫描结果保留。运行中的任务会被跳过，需要先停止。</span>
          <label className="xl-check-row">
            <Checkbox checked={purge} onCheckedChange={(value) => setPurge(value === true)} />
            连同任务产生的数据一起彻底删除（不可恢复）
          </label>
        </div>
      </ConfirmDialog>
    </div>
  );
}
