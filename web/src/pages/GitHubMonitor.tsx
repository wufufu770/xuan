/** GitHub 泄露监控：关键字代码搜索的一次性任务、Cron 周期监控与命中结果。
 *  Token 在「数据源与凭证」页配置；未配置时创建任务可以下发但执行会失败。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { Plus, Play, Pause, Trash2, RefreshCw } from "lucide-react";
import {
  Button,
  ConfirmDialog,
  Drawer,
  Empty,
  Field,
  Input,
  PageHead,
  Pager,
  SearchInput,
  Segmented,
  StatusDot,
  Table,
  TabNav,
  Tag,
  type Column,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { http } from "../lib/api";
import { useListState } from "../lib/listState";
import { useAction, useInvalidate, useList } from "../lib/query";
import { fmtDate, fmtNum } from "../lib/format";
import type { GithubResultItem, GithubSchedulerItem, GithubTaskItem } from "../lib/types";

type TabKey = "monitor" | "task" | "result";

const SCHEDULER_STATUS: Record<string, { tone: "azure" | "dim"; label: string; pulse: boolean }> = {
  running: { tone: "azure", label: "监控中", pulse: true },
  stop: { tone: "dim", label: "已停止", pulse: false },
};
const TASK_STATUS: Record<string, { tone: "azure" | "jade" | "rose" | "dim"; label: string; pulse: boolean }> = {
  waiting: { tone: "azure", label: "等待中", pulse: true },
  done: { tone: "jade", label: "已完成", pulse: false },
  error: { tone: "rose", label: "异常", pulse: false },
  stop: { tone: "dim", label: "已停止", pulse: false },
};

const EMPTY_SCHEDULER_FORM = { name: "", keyword: "", cron: "0 9 * * *" };
const EMPTY_TASK_FORM = { name: "", keyword: "" };

/** 每个页签共用的批量操作语义 */
type Ask = { kind: "stop" | "recover" | "delete"; ids: string[] } | null;
/** 一次性任务没有恢复语义 */
type TaskAsk = { kind: "stop" | "delete"; ids: string[] } | null;

/* ============================================================ 周期监控 */

function MonitorTab({ tokenReady }: { tokenReady: boolean | undefined }) {
  const { canWrite } = useAuth();
  const state = useListState({ urlKey: "gh_monitor" });
  const invalidate = useInvalidate();
  const [selected, setSelected] = React.useState<Set<string>>(() => new Set());
  const [ask, setAsk] = React.useState<Ask>(null);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [form, setForm] = React.useState(EMPTY_SCHEDULER_FORM);

  const status = state.extra.status ?? "";
  const list = useList<GithubSchedulerItem>(
    "/api/github_scheduler/",
    {
      page: state.page,
      size: state.size,
      filter: {
        name: state.keyword || undefined,
        status: status || undefined,
      },
    },
  );

  const afterChange = () => {
    setSelected(new Set());
    void invalidate("/api/github_scheduler/");
  };

  const batch = useAction(
    (vars: { kind: "stop" | "recover" | "delete"; ids: string[] }) =>
      http.post(`/api/github_scheduler/${vars.kind === "delete" ? "delete" : vars.kind}/`, { _id: vars.ids }),
    {
      success: (_result, vars) =>
        vars.kind === "delete" ? `已删除 ${vars.ids.length} 个监控任务` : "已更新监控任务状态",
      error: "操作失败",
      onSuccess: () => {
        setAsk(null);
        afterChange();
      },
    },
  );

  const create = useAction(async () => {
    return await http.post("/api/github_scheduler/", {
      name: form.name.trim(),
      keyword: form.keyword.trim(),
      cron: form.cron.trim(),
    });
  }, {
    success: "监控任务已创建，到点自动执行",
    error: "创建失败",
    onSuccess: () => {
      setCreateOpen(false);
      setForm(EMPTY_SCHEDULER_FORM);
      afterChange();
    },
  });

  const busy = batch.loading || create.loading;
  const allIds = list.items.map((item) => item._id);

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const columns: Column<GithubSchedulerItem>[] = [
    {
      key: "name",
      title: "名称",
      render: (row) => <span className="xl-cell-main">{row.name}</span>,
    },
    {
      key: "keyword",
      title: "监控关键字",
      mono: true,
      render: (row) => (
        <span className="u-truncate" style={{ maxWidth: 260 }} title={row.keyword}>
          {row.keyword}
        </span>
      ),
    },
    {
      key: "cron",
      title: "周期",
      render: (row) => <Tag title={row.cron}>Cron · {row.cron}</Tag>,
    },
    {
      key: "next_run_date",
      title: "下次执行",
      mono: true,
      render: (row) => <span className={row.status === "running" ? "" : "u-dim"}>{row.next_run_date || "—"}</span>,
    },
    {
      key: "run_number",
      title: "已执行",
      render: (row) => (
        <span className="u-num">
          {fmtNum(row.run_number)} 次{row.last_run_date && row.last_run_date !== "-" ? <span className="u-dim"> · 上次 {fmtDate(row.last_run_date)}</span> : null}
        </span>
      ),
    },
    {
      key: "status",
      title: "状态",
      render: (row) => {
        const view = SCHEDULER_STATUS[row.status] ?? { tone: "dim" as const, label: row.status, pulse: false };
        return (
          <StatusDot tone={view.tone} pulse={view.pulse}>
            {view.label}
          </StatusDot>
        );
      },
    },
  ];

  return (
    <>
      <div className="filters">
        <Segmented
          value={status}
          options={[
            { key: "", label: "全部" },
            { key: "running", label: "监控中" },
            { key: "stop", label: "已停止" },
          ]}
          onChange={(value) => {
            state.setExtra({ status: value || null });
            state.setPage(1);
          }}
        />
        <span className="u-grow" />
        {canWrite && selected.size > 0 && (
          <>
            <span className="u-muted">已选 {selected.size} 项</span>
            <Button
              size="sm"
              onClick={() => setAsk({ kind: "stop", ids: [...selected] })}
              disabled={[...selected].every((id) => list.items.find((item) => item._id === id)?.status !== "running")}
            >
              <Pause size={13} /> 停止
            </Button>
            <Button
              size="sm"
              onClick={() => setAsk({ kind: "recover", ids: [...selected] })}
              disabled={[...selected].every((id) => list.items.find((item) => item._id === id)?.status !== "stop")}
            >
              <Play size={13} /> 恢复
            </Button>
            <Button size="sm" variant="danger" onClick={() => setAsk({ kind: "delete", ids: [...selected] })}>
              <Trash2 size={13} /> 删除
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              取消
            </Button>
          </>
        )}
        {canWrite && (
          <Button variant="primary" onClick={() => setCreateOpen(true)}>
            <Plus size={14} /> 新建监控
          </Button>
        )}
        <SearchInput
          value={state.keywordInput}
          onChange={(event) => {
            state.setKeywordInput(event.target.value);
          }}
          placeholder="搜索监控名称"
          className="w-lg"
        />
        <Button icon aria-label="刷新" onClick={() => void list.refetch()}>
          <RefreshCw size={14} />
        </Button>
      </div>

      <div className="panel">
        <Table<GithubSchedulerItem>
          columns={columns}
          rows={list.items}
          rowKey={(row) => row._id}
          loading={list.isLoading}
          error={list.error}
          onRetry={() => void list.refetch()}
          empty={
            <Empty>
              还没有监控任务。建一个关键字监控后，调度器按 Cron 周期搜索 GitHub 代码并记录新增命中。
            </Empty>
          }
          selected={selected}
          onToggleRow={toggle}
          onSelectAll={(checked) => setSelected(checked ? new Set(allIds) : new Set())}
        />
        <div className="table-foot">
          <span className="u-grow" />
          <Pager
            page={state.page}
            size={state.size}
            total={list.total}
            onPageChange={(next) => state.setPage(next)}
            onSizeChange={(next) => state.setSize(next)}
          />
        </div>
      </div>

      <Drawer
        open={createOpen}
        onOpenChange={(open) => {
          setCreateOpen(open);
          if (!open) setForm(EMPTY_SCHEDULER_FORM);
        }}
        title="新建监控任务"
        description="按 Cron 周期用关键字搜索 GitHub 代码，增量结果记入命中列表"
        size="sm"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setCreateOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={create.loading}
              disabled={!form.name.trim() || !form.keyword.trim() || !form.cron.trim()}
              onClick={() => create.run()}
            >
              创建
            </Button>
          </>
        }
      >
        <div className="pw-form">
          <Field label="名称" required>
            <Input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="例如：公司域名泄露监控" />
          </Field>
          <Field
            label="监控关键字"
            required
            hint="GitHub 代码搜索语法，例如 example.com password"
          >
            <Input
              value={form.keyword}
              onChange={(event) => setForm({ ...form, keyword: event.target.value })}
              placeholder="example.com password"
            />
          </Field>
          <Field label="Cron 表达式" required hint="分 时 日 月 周，例如 0 9 * * *（每天上午 9 点）">
            <Input value={form.cron} onChange={(event) => setForm({ ...form, cron: event.target.value })} mono />
          </Field>
          {!tokenReady && (
            <Tag>尚未配置 GitHub Token：请先到「数据源与凭证 → 情报平台」配置，否则任务执行会失败。</Tag>
          )}
        </div>
      </Drawer>

      <ConfirmDialog
        open={ask !== null}
        onOpenChange={(open) => {
          if (!open) setAsk(null);
        }}
        title={
          ask?.kind === "delete"
            ? `删除 ${ask.ids.length} 个监控任务`
            : ask?.kind === "stop"
              ? "停止选中的监控任务"
              : "恢复选中的监控任务"
        }
        danger={ask?.kind === "delete"}
        confirmText={ask?.kind === "delete" ? "删除" : ask?.kind === "stop" ? "停止" : "恢复"}
        loading={busy}
        onConfirm={() => {
          if (ask) batch.run({ kind: ask.kind, ids: ask.ids });
        }}
      >
        {ask?.kind === "delete"
          ? "监控任务删除后不再触发；已产出的命中结果保留。"
          : ask?.kind === "stop"
            ? "停止后不再按计划触发，之后可以恢复。"
            : "恢复后重新按计划触发。"}
      </ConfirmDialog>
    </>
  );
}

/* ========================================================== 一次性任务 */

function TaskTab({ tokenReady }: { tokenReady: boolean | undefined }) {
  const { canWrite } = useAuth();
  const state = useListState({ urlKey: "gh_task" });
  const invalidate = useInvalidate();
  const [selected, setSelected] = React.useState<Set<string>>(() => new Set());
  const [ask, setAsk] = React.useState<TaskAsk>(null);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [form, setForm] = React.useState(EMPTY_TASK_FORM);

  const status = state.extra.status ?? "";
  const list = useList<GithubTaskItem>(
    "/api/github_task/",
    {
      page: state.page,
      size: state.size,
      filter: {
        name: state.keyword || undefined,
        status: status || undefined,
      },
    },
  );

  const afterChange = () => {
    setSelected(new Set());
    void invalidate("/api/github_task/");
  };

  const batch = useAction(
    (vars: { kind: "stop" | "delete"; ids: string[] }) =>
      http.post(`/api/github_task/${vars.kind}/`, { _id: vars.ids }),
    {
      success: (_result, vars) => (vars.kind === "delete" ? `已删除 ${vars.ids.length} 个任务` : "已停止任务"),
      error: "操作失败",
      onSuccess: () => {
        setAsk(null);
        afterChange();
      },
    },
  );

  const create = useAction(async () => {
    return await http.post("/api/github_task/", {
      name: form.name.trim(),
      keyword: form.keyword.trim(),
    });
  }, {
    success: "任务已提交执行",
    error: "创建失败",
    onSuccess: () => {
      setCreateOpen(false);
      setForm(EMPTY_TASK_FORM);
      afterChange();
    },
  });

  const busy = batch.loading || create.loading;
  const allIds = list.items.map((item) => item._id);

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const columns: Column<GithubTaskItem>[] = [
    {
      key: "name",
      title: "名称",
      render: (row) => <span className="xl-cell-main">{row.name}</span>,
    },
    {
      key: "keyword",
      title: "搜索关键字",
      mono: true,
      render: (row) => (
        <span className="u-truncate" style={{ maxWidth: 300 }} title={row.keyword}>
          {row.keyword}
        </span>
      ),
    },
    {
      key: "start_time",
      title: "开始 / 结束",
      mono: true,
      render: (row) => (
        <span className="u-dim">
          {row.start_time && row.start_time !== "-" ? fmtDate(row.start_time) : "—"}
          {" / "}
          {row.end_time && row.end_time !== "-" ? fmtDate(row.end_time) : "—"}
        </span>
      ),
    },
    {
      key: "status",
      title: "状态",
      render: (row) => {
        const view = TASK_STATUS[row.status] ?? { tone: "dim" as const, label: row.status, pulse: false };
        return (
          <StatusDot tone={view.tone} pulse={view.pulse}>
            {view.label}
          </StatusDot>
        );
      },
    },
  ];

  return (
    <>
      <div className="filters">
        <Segmented
          value={status}
          options={[
            { key: "", label: "全部" },
            { key: "waiting", label: "等待中" },
            { key: "done", label: "已完成" },
            { key: "error", label: "异常" },
            { key: "stop", label: "已停止" },
          ]}
          onChange={(value) => {
            state.setExtra({ status: value || null });
            state.setPage(1);
          }}
        />
        <span className="u-grow" />
        {canWrite && selected.size > 0 && (
          <>
            <span className="u-muted">已选 {selected.size} 项</span>
            <Button
              size="sm"
              onClick={() => setAsk({ kind: "stop", ids: [...selected] })}
              disabled={[...selected].every((id) => ["waiting"].includes(list.items.find((item) => item._id === id)?.status ?? ""))}
            >
              <Pause size={13} /> 停止
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() => setAsk({ kind: "delete", ids: [...selected] })}
              disabled={[...selected].some((id) => !["done", "stop", "error"].includes(list.items.find((item) => item._id === id)?.status ?? ""))}
            >
              <Trash2 size={13} /> 删除
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              取消
            </Button>
          </>
        )}
        {canWrite && (
          <Button variant="primary" onClick={() => setCreateOpen(true)}>
            <Plus size={14} /> 新建任务
          </Button>
        )}
        <SearchInput
          value={state.keywordInput}
          onChange={(event) => {
            state.setKeywordInput(event.target.value);
          }}
          placeholder="搜索任务名称"
          className="w-lg"
        />
        <Button icon aria-label="刷新" onClick={() => void list.refetch()}>
          <RefreshCw size={14} />
        </Button>
      </div>

      <div className="panel">
        <Table<GithubTaskItem>
          columns={columns}
          rows={list.items}
          rowKey={(row) => row._id}
          loading={list.isLoading}
          error={list.error}
          onRetry={() => void list.refetch()}
          empty={
            <Empty>
              还没有一次性任务。提交关键字后立即执行一次 GitHub 代码搜索，结果在「命中结果」页签查看。
            </Empty>
          }
          selected={selected}
          onToggleRow={toggle}
          onSelectAll={(checked) => setSelected(checked ? new Set(allIds) : new Set())}
        />
        <div className="table-foot">
          <span className="u-grow" />
          <Pager
            page={state.page}
            size={state.size}
            total={list.total}
            onPageChange={(next) => state.setPage(next)}
            onSizeChange={(next) => state.setSize(next)}
          />
        </div>
      </div>

      <Drawer
        open={createOpen}
        onOpenChange={(open) => {
          setCreateOpen(open);
          if (!open) setForm(EMPTY_TASK_FORM);
        }}
        title="新建一次性任务"
        description="提交后立即用关键字执行一次 GitHub 代码搜索"
        size="sm"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setCreateOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={create.loading}
              disabled={!form.name.trim() || !form.keyword.trim()}
              onClick={() => create.run()}
            >
              创建
            </Button>
          </>
        }
      >
        <div className="pw-form">
          <Field label="名称" required>
            <Input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="例如：临时排查某关键字" />
          </Field>
          <Field label="搜索关键字" required hint="GitHub 代码搜索语法，例如 example.com password">
            <Input
              value={form.keyword}
              onChange={(event) => setForm({ ...form, keyword: event.target.value })}
              placeholder="example.com password"
            />
          </Field>
          {!tokenReady && (
            <Tag>尚未配置 GitHub Token：请先到「数据源与凭证 → 情报平台」配置，否则任务执行会失败。</Tag>
          )}
        </div>
      </Drawer>

      <ConfirmDialog
        open={ask !== null}
        onOpenChange={(open) => {
          if (!open) setAsk(null);
        }}
        title={ask?.kind === "delete" ? `删除 ${ask.ids.length} 个任务` : "停止选中的任务"}
        danger={ask?.kind === "delete"}
        confirmText={ask?.kind === "delete" ? "删除" : "停止"}
        loading={busy}
        onConfirm={() => {
          if (ask) batch.run({ kind: ask.kind, ids: ask.ids });
        }}
      >
        {ask?.kind === "delete"
          ? "删除任务会同时删除其搜索结果；仅已结束（完成/停止/异常）的任务可删除。"
          : "仅等待中的任务可以停止。"}
      </ConfirmDialog>
    </>
  );
}

/* ============================================================ 命中结果 */

function ResultTab() {
  const state = useListState({ urlKey: "gh_result" });
  const [detail, setDetail] = React.useState<GithubResultItem | null>(null);

  const list = useList<GithubResultItem>(
    "/api/github_monitor_result/",
    {
      page: state.page,
      size: state.size,
      filter: {
        keyword: state.keyword || undefined,
        repo_full_name: state.keyword || undefined,
      },
    },
  );

  const columns: Column<GithubResultItem>[] = [
    {
      key: "path",
      title: "路径",
      mono: true,
      render: (row) => (
        <button
          type="button"
          className="xl-cell-main"
          style={{ all: "unset", cursor: "pointer", textDecoration: "underline", textUnderlineOffset: 3 }}
          onClick={() => setDetail(row)}
        >
          <span className="u-truncate" style={{ maxWidth: 320 }}>
            {row.path || "（无路径）"}
          </span>
        </button>
      ),
    },
    {
      key: "repo_full_name",
      title: "仓库",
      mono: true,
      render: (row) => (
        <span className="u-truncate" style={{ maxWidth: 220 }} title={row.repo_full_name}>
          {row.repo_full_name || "—"}
        </span>
      ),
    },
    {
      key: "keyword",
      title: "命中关键字",
      mono: true,
      render: (row) => <span className="u-dim">{row.keyword || "—"}</span>,
    },
  ];

  return (
    <>
      <div className="filters">
        <span className="u-grow" />
        <SearchInput
          value={state.keywordInput}
          onChange={(event) => {
            state.setKeywordInput(event.target.value);
          }}
          placeholder="搜索仓库或关键字"
          className="w-lg"
        />
        <Button icon aria-label="刷新" onClick={() => void list.refetch()}>
          <RefreshCw size={14} />
        </Button>
      </div>

      <div className="panel">
        <Table<GithubResultItem>
          columns={columns}
          rows={list.items}
          rowKey={(row) => row._id}
          loading={list.isLoading}
          error={list.error}
          onRetry={() => void list.refetch()}
          empty={
            <Empty>
              还没有命中结果。周期监控或一次性任务执行后，GitHub 代码搜索的新增命中会出现在这里。
            </Empty>
          }
        />
        <div className="table-foot">
          <span className="u-grow" />
          <Pager
            page={state.page}
            size={state.size}
            total={list.total}
            onPageChange={(next) => state.setPage(next)}
            onSizeChange={(next) => state.setSize(next)}
          />
        </div>
      </div>

      <Drawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title={detail?.path || "命中详情"}
        description={detail?.repo_full_name || undefined}
        size="md"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setDetail(null)}>关闭</Button>
          </>
        }
      >
        <pre className="u-mono" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all", fontSize: 12 }}>
          {detail?.human_content || "（无内容）"}
        </pre>
      </Drawer>
    </>
  );
}

/* ================================================================ 页面 */

export default function GitHubMonitor() {
  useShellTitle("GitHub 泄露监控");
  const [tab, setTab] = React.useState<TabKey>("monitor");
  const invalidate = useInvalidate();

  const integration = useQuery({
    queryKey: ["integration"],
    queryFn: ({ signal }) => http.get<{ groups: { items: { vendor: string; configured: boolean }[] }[] }>("/api/integration/", {}, signal),
    refetchOnWindowFocus: false,
  });
  const tokenReady = integration.data?.groups
    ?.flatMap((group) => group.items)
    .find((item) => item.vendor === "github")?.configured;

  function refresh() {
    void invalidate();
  }

  return (
    <div className="xl-page">
      <PageHead
        title="GitHub 泄露监控"
        sub="用关键字监控 GitHub 代码泄露：周期监控由调度器按 Cron 触发，一次性任务立即执行。"
        actions={
          <Button icon aria-label="刷新" onClick={refresh}>
            <RefreshCw size={14} />
          </Button>
        }
      />
      <TabNav
        label="GitHub 监控视图"
        items={[
          { key: "monitor", label: "周期监控" },
          { key: "task", label: "一次性任务" },
          { key: "result", label: "命中结果" },
        ]}
        current={tab}
        onPick={(key) => setTab(key as TabKey)}
      />
      {tab === "monitor" ? <MonitorTab tokenReady={tokenReady} /> : tab === "task" ? <TaskTab tokenReady={tokenReady} /> : <ResultTab />}
      <div className="u-row u-dim" style={{ gap: 6, marginTop: 14, fontSize: 12 }}>
        GitHub Token 在「数据源与凭证 → 情报平台」配置；未配置时任务下发成功但执行会失败。
      </div>
    </div>
  );
}
