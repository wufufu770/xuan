/** 任务详情：基本信息、资产统计、按执行顺序排列的阶段进度。 */
import * as React from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { RotateCcw, Square, Trash2 } from "lucide-react";
import { Button, ConfirmDialog, CopyButton, Drawer, ErrorState, KeyValue, PageHead, Panel, Select, StatusDot, TabNav } from "../ui";
import { ASSET_TABS, type AssetTab } from "../app/nav";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { http, type Page } from "../lib/api";
import { useAction, useInvalidate, useList } from "../lib/query";
import { STAGES, STAGE_GROUP_LABEL, STAGE_GROUP_ORDER, isTaskActive, stageLabel, stageStatusView, taskStatusView, type StageInfo } from "../lib/task";
import type { ScopeItem, StageItem, TaskItem } from "../lib/types";
import { fmtDate, fmtDuration, fmtNum } from "../lib/format";
import { useListState } from "../lib/listState";
import { CertTable, ClueTable, DomainTable, FileleakTable, IpTable, SiteTable, UrlTable } from "./assets/AssetTables";
import { SensitivePanel } from "./assets/SensitivePanel";

const TYPE_LABEL: Record<string, string> = { domain: "域名", ip: "IP", fofa: "FOFA" };
const SYNC_LABEL: Record<string, string> = { waiting: "等待同步", running: "同步中", error: "同步失败" };
const STAT_TILES: Array<[key: keyof NonNullable<TaskItem["statistic"]>, label: string]> = [
  ["site_cnt", "站点"],
  ["domain_cnt", "域名"],
  ["ip_cnt", "IP"],
  ["cert_cnt", "证书"],
  ["service_cnt", "服务"],
  ["url_cnt", "URL"],
  ["fileleak_cnt", "文件泄漏"],
  ["wih_cnt", "资产线索"],
];

function count(value: number | string | null | undefined): string {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? fmtNum(parsed) : "—";
}

function secondsOf(task: TaskItem | undefined, now: number): number | null {
  if (!task?.start_time || task.start_time === "-") return null;
  const start = new Date(task.start_time.replace(" ", "T")).getTime();
  if (!Number.isFinite(start)) return null;
  const ended = task.end_time && task.end_time !== "-" ? new Date(task.end_time.replace(" ", "T")).getTime() : now;
  return Number.isFinite(ended) ? Math.max(0, (ended - start) / 1000) : null;
}

function StageRow({ info, item }: { info: Pick<StageInfo, "stage" | "name">; item?: StageItem }) {
  const view = item ? stageStatusView(item.status) : { tone: "dim" as const, label: "未执行", pulse: false };
  const problem = item?.error || item?.skip_reason || item?.partial_reason || item?.warning;
  return (
    <div className={`st st--${item ? item.status : "idle"}`}>
      <span className="st__dot" />
      <span className="st__name" title={info.stage}>
        {info.name}
      </span>
      <span className="st__state">
        <StatusDot tone={view.tone} pulse={view.pulse}>
          {view.label}
        </StatusDot>
      </span>
      <span className="st__io u-num">{item && item.status !== "running" && item.input_count !== undefined ? `${count(item.input_count)} → ${count(item.output_count)}` : ""}</span>
      <span className="st__time u-num">{item?.status === "running" && !item.elapsed ? "—" : fmtDuration(item?.elapsed)}</span>
      {problem && (
        <span className={`st__note${item?.error ? " st__note--error" : ""}`} title={problem}>
          {problem}
        </span>
      )}
    </div>
  );
}

/** 本次任务发现的资产：与资产库同一批表，固定按 task_id 过滤 */
function TaskAssets({ taskId }: { taskId: string }) {
  const [tab, setTab] = React.useState<AssetTab>("site");
  const state = useListState({ defaultSize: 10 });
  const fixed = { task_id: taskId };
  return (
    <Panel title="本次任务发现的资产" body={false}>
      <div style={{ padding: "0 14px" }}>
        <TabNav label="资产类型" items={ASSET_TABS.map((item) => ({ key: item.key, label: item.label }))} current={tab} onPick={setTab} />
      </div>
      <div style={{ padding: "0 14px 14px" }}>
        {tab === "domain" && <DomainTable state={state} fixed={fixed} />}
        {tab === "site" && <SiteTable state={state} fixed={fixed} />}
        {tab === "ip" && <IpTable state={state} fixed={fixed} />}
        {tab === "cert" && <CertTable state={state} fixed={fixed} />}
        {tab === "url" && <UrlTable state={state} fixed={fixed} />}
        {tab === "fileleak" && <FileleakTable state={state} fixed={fixed} />}
        {tab === "clue" && <ClueTable state={state} fixed={fixed} />}
        {tab === "sensitive" && <SensitivePanel state={state} scopeQuery={fixed} />}
      </div>
    </Panel>
  );
}

export default function TaskDetail() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const { canWrite } = useAuth();
  const invalidate = useInvalidate();
  const [showIdle, setShowIdle] = React.useState(false);
  const [ask, setAsk] = React.useState<"stop" | "restart" | "delete" | null>(null);
  const [syncOpen, setSyncOpen] = React.useState(false);
  const [scopeId, setScopeId] = React.useState("");
  const [now, setNow] = React.useState(() => Date.now());
  const validId = /^[0-9a-f]{24}$/i.test(id);

  const taskQuery = useQuery({
    queryKey: ["task", id],
    queryFn: ({ signal }) => http.get<Page<TaskItem> | null>("/api/task/", { _id: id }, signal),
    enabled: validId,
    refetchInterval: (query) => (isTaskActive(query.state.data?.items?.[0]?.status) ? 8000 : false),
  });
  const task = taskQuery.data?.items?.[0];

  const stageQuery = useQuery({
    queryKey: ["task-stages", id],
    queryFn: ({ signal }) => http.get<Page<StageItem> | null>("/api/task/stage/", { task_id: id, size: 200 }, signal),
    enabled: validId,
    refetchInterval: isTaskActive(task?.status) ? 8000 : false,
  });

  const active = isTaskActive(task?.status);
  React.useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setNow(Date.now()), 30_000);
    return () => window.clearInterval(timer);
  }, [active]);

  useShellTitle(task?.name ?? "任务详情");

  const stageMap = React.useMemo(() => new Map((stageQuery.data?.items ?? []).map((item) => [item.stage, item])), [stageQuery.data]);
  const recorded = STAGES.filter((item) => stageMap.has(item.stage));
  const idle = STAGES.length - recorded.length;
  const unknown = (stageQuery.data?.items ?? []).filter((item) => !STAGES.some((known) => known.stage === item.stage));
  const finished = recorded.filter((item) => ["done", "done_with_warnings", "partial", "stop"].includes(stageMap.get(item.stage)?.status ?? "")).length;
  const failed = recorded.filter((item) => stageMap.get(item.stage)?.status === "error").length;

  const scopes = useList<ScopeItem>("/api/asset_scope/", { page: 1, size: 100, filter: { scope_type: "domain" } }, { enabled: syncOpen });

  const stop = useAction(() => http.get(`/api/task/stop/${id}`), {
    success: "已发送停止指令",
    error: "停止失败",
    onSuccess: () => {
      setAsk(null);
      void invalidate("/api/task/");
    },
  });
  const restart = useAction(() => http.post("/api/task/restart/", { task_id: [id] }), {
    success: "已按原配置新建任务，正在跳转",
    error: "重新运行失败",
    onSuccess: () => {
      setAsk(null);
      void invalidate("/api/task/");
      navigate("/tasks");
    },
  });
  const remove = useAction(() => http.post("/api/task/delete/", { task_id: [id] }), {
    success: "任务已归档",
    error: "删除失败",
    onSuccess: () => {
      setAsk(null);
      void invalidate("/api/task/");
      navigate("/tasks");
    },
  });
  const sync = useAction(() => http.post("/api/task/sync/", { task_id: id, scope_id: scopeId }), {
    success: "已提交同步，稍后在「同步到资产分组」一栏查看进度",
    error: "同步失败",
    onSuccess: () => {
      setSyncOpen(false);
      void taskQuery.refetch();
    },
  });
  const busy = stop.loading || restart.loading || remove.loading;

  if (!validId) {
    return (
      <div className="xl-page">
        <ErrorState message="任务 ID 格式无效" />
        <Link to="/tasks" className="linkbtn">
          返回任务列表
        </Link>
      </div>
    );
  }
  if (taskQuery.error) {
    return (
      <div className="xl-page">
        <ErrorState message={`任务加载失败：${taskQuery.error.message}`} onRetry={() => void taskQuery.refetch()} />
      </div>
    );
  }
  if (taskQuery.data && !task) {
    return (
      <div className="xl-page">
        <ErrorState message="任务不存在，或已被归档删除" />
        <Link to="/tasks" className="linkbtn">
          返回任务列表
        </Link>
      </div>
    );
  }

  const view = task ? taskStatusView(task.status) : null;
  const options = (task?.options ?? {}) as Record<string, unknown>;
  const canSync = task && task.type === "domain" && !active && task.sync_status !== "waiting" && task.sync_status !== "running";

  return (
    <div className="xl-page">
      <PageHead
        title={
          <span className="u-row">
            {task?.name ?? (taskQuery.isPending ? "加载中" : "任务详情")}
            {view && (
              <StatusDot tone={view.tone} pulse={view.pulse}>
                {view.label}
              </StatusDot>
            )}
          </span>
        }
        sub={
          task ? (
            <span className="u-row">
              <span className="u-mono">{task.target}</span>
              <span className="u-dim">·</span>
              <span>{TYPE_LABEL[task.type ?? ""] ?? task.type}</span>
              {typeof options.policy_name === "string" && options.policy_name && (
                <>
                  <span className="u-dim">·</span>
                  <span>策略 {options.policy_name}</span>
                </>
              )}
            </span>
          ) : undefined
        }
        actions={
          canWrite && task ? (
            <>
              {active && (
                <Button onClick={() => setAsk("stop")}>
                  <Square size={12} /> 停止
                </Button>
              )}
              {!active && (
                <Button onClick={() => setAsk("restart")}>
                  <RotateCcw size={13} /> 重新运行
                </Button>
              )}
              <Button variant="danger" onClick={() => setAsk("delete")}>
                <Trash2 size={13} /> 删除
              </Button>
            </>
          ) : undefined
        }
      />

      {task && (
        <>
          <div className="stat-grid">
            {STAT_TILES.map(([key, label]) => (
              <div className="stat" key={key}>
                <span className="stat__label">{label}</span>
                <span className="stat__value">{count(task.statistic?.[key])}</span>
              </div>
            ))}
          </div>

          <div className="grid grid--21">
            <Panel
              title="阶段进度"
              extra={
                <span className="u-muted u-num">
                  已结束 {finished} / {recorded.length}
                  {failed > 0 && <span className="u-rose"> · 失败 {failed}</span>}
                </span>
              }
            >
              {stageQuery.isPending ? (
                <div className="route-loading xl-spinner" />
              ) : stageQuery.error ? (
                <ErrorState message={stageQuery.error.message} onRetry={() => void stageQuery.refetch()} />
              ) : (
                <>
                  <div className="prog" style={{ marginBottom: 14 }}>
                    <span className={`prog__bar${failed > 0 ? "" : " prog__bar--jade"}`} style={{ width: `${recorded.length ? (finished / recorded.length) * 100 : 0}%` }} />
                  </div>
                  <div className="st-list">
                    {STAGE_GROUP_ORDER.map((group) => {
                      const rows = (showIdle ? STAGES : recorded).filter((item) => item.group === group);
                      if (rows.length === 0) return null;
                      return (
                        <div key={group}>
                          <div className="st__group">{STAGE_GROUP_LABEL[group]}</div>
                          {rows.map((item) => (
                            <StageRow key={item.stage} info={item} item={stageMap.get(item.stage)} />
                          ))}
                        </div>
                      );
                    })}
                    {unknown.map((item) => (
                      <StageRow key={item.stage} info={{ stage: item.stage, name: item.display_name || stageLabel(item.stage) }} item={item} />
                    ))}
                  </div>
                  {idle > 0 && (
                    <button className="linkbtn" style={{ marginTop: 12, fontSize: 12 }} onClick={() => setShowIdle((value) => !value)}>
                      {showIdle ? "收起未执行的阶段" : `显示未执行的 ${idle} 个阶段`}
                    </button>
                  )}
                </>
              )}
            </Panel>

            <div className="grid">
              <Panel title="基本信息">
                <KeyValue
                  items={[
                    [
                      "任务 ID",
                      <span className="u-row">
                        <span className="u-mono">{task._id}</span>
                        <CopyButton value={task._id} />
                      </span>,
                    ],
                    ["开始时间", <span className="u-num">{fmtDate(task.start_time)}</span>],
                    ["结束时间", <span className="u-num">{task.end_time && task.end_time !== "-" ? fmtDate(task.end_time) : "—"}</span>],
                    ["耗时", <span className="u-num">{fmtDuration(secondsOf(task, now))}</span>],
                    ["任务类型", TYPE_LABEL[task.type ?? ""] ?? task.type ?? "—"],
                    ["执行阶段", task.workflow_phase ? <span className="u-mono">{task.workflow_phase}</span> : "—"],
                    ...(task.stop_reason ? [["停止原因", task.stop_reason] as [React.ReactNode, React.ReactNode]] : []),
                    ...(task.workflow_error ? [["流程异常", task.workflow_error] as [React.ReactNode, React.ReactNode]] : []),
                  ]}
                />
              </Panel>

              <Panel title="同步到资产分组">
                {task.sync_status && task.sync_status !== "default" ? (
                  <KeyValue
                    items={[
                      ["状态", SYNC_LABEL[task.sync_status] ?? task.sync_status],
                      ...(task.sync_scope_id ? [["目标分组", <span className="u-mono">{task.sync_scope_id}</span>] as [React.ReactNode, React.ReactNode]] : []),
                      ...(task.sync_error ? [["错误", task.sync_error] as [React.ReactNode, React.ReactNode]] : []),
                    ]}
                  />
                ) : (
                  <div className="u-muted" style={{ marginBottom: canSync ? 12 : 0 }}>
                    仅支持已结束的域名任务；任务目标需要落在目标分组的范围内，同步完成后分组内会出现这次任务发现的资产。
                  </div>
                )}
                {canSync && canWrite && (
                  <Button size="sm" onClick={() => setSyncOpen(true)}>
                    同步…
                  </Button>
                )}
              </Panel>
            </div>
          </div>

          <TaskAssets taskId={task._id} />
        </>
      )}

      <Drawer
        open={syncOpen}
        onOpenChange={setSyncOpen}
        title="同步到资产分组"
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setSyncOpen(false)}>
              取消
            </Button>
            <Button variant="primary" loading={sync.loading} disabled={!scopeId} onClick={() => sync.run().catch(() => undefined)}>
              开始同步
            </Button>
          </>
        }
      >
        <Select value={scopeId} onChange={(event) => setScopeId(event.target.value)} autoFocus>
          <option value="">选择资产分组</option>
          {scopes.items.map((item) => (
            <option key={item._id} value={item._id}>
              {item.name}（{item.scope_array.length} 个范围）
            </option>
          ))}
        </Select>
      </Drawer>

      <ConfirmDialog
        open={ask === "stop"}
        onOpenChange={(open) => !open && setAsk(null)}
        title="停止这个任务？"
        confirmText="停止"
        loading={busy}
        onConfirm={() => stop.run().catch(() => setAsk(null))}
      >
        运行中的扫描器进程会被终止，已完成阶段的结果会保留。
      </ConfirmDialog>

      <ConfirmDialog
        open={ask === "restart"}
        onOpenChange={(open) => !open && setAsk(null)}
        title="重新运行这个任务？"
        confirmText="重新运行"
        loading={busy}
        onConfirm={() => restart.run().catch(() => setAsk(null))}
      >
        按原配置新建一个任务，名称加「重新运行-」前缀；当前任务和它的结果保留不动。
      </ConfirmDialog>

      <ConfirmDialog
        open={ask === "delete"}
        onOpenChange={(open) => !open && setAsk(null)}
        title="删除这个任务？"
        confirmText="删除"
        danger
        loading={busy}
        onConfirm={() => remove.run().catch(() => setAsk(null))}
      >
        任务会从列表移除并归档，扫描结果保留。
      </ConfirmDialog>
    </div>
  );
}
