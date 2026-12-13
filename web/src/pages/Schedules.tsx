/** 计划任务：定时单次与周期任务，下发后由 scheduler 生成正式任务。 */
import * as React from "react";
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
  Select,
  StatusDot,
  Table,
  Tag,
  Textarea,
  type Column,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { http } from "../lib/api";
import { useListState } from "../lib/listState";
import { useAction, useInvalidate, useList } from "../lib/query";
import { fmtDate, fmtNum } from "../lib/format";
import type { StatusView } from "../lib/task";
import type { PolicyItem, TaskScheduleItem } from "../lib/types";

const STATUS_VIEW: Record<string, StatusView> = {
  scheduled: { tone: "azure", label: "计划中", pulse: true },
  stop: { tone: "dim", label: "已停止", pulse: false },
  done: { tone: "jade", label: "已完成", pulse: false },
  error: { tone: "rose", label: "异常", pulse: false },
};
const STATUS_FILTERS = [
  { key: "scheduled", label: "计划中" },
  { key: "stop", label: "已停止" },
  { key: "done", label: "已完成" },
  { key: "error", label: "异常" },
];

type Ask = { kind: "stop" | "recover" | "delete"; ids: string[] } | null;

const EMPTY_FORM = {
  name: "",
  target: "",
  schedule_type: "recurrent_scan" as "recurrent_scan" | "future_scan",
  policy_id: "",
  cron: "0 3 * * 1",
  start_date: "",
};

export default function Schedules() {
  useShellTitle("计划任务");
  const { canWrite } = useAuth();
  const state = useListState({ urlKey: "schedule" });
  const invalidate = useInvalidate();
  const [selected, setSelected] = React.useState<Set<string>>(() => new Set());
  const [ask, setAsk] = React.useState<Ask>(null);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [form, setForm] = React.useState(EMPTY_FORM);

  const status = state.extra.status ?? "";
  const type = state.extra.type ?? "";
  const list = useList<TaskScheduleItem>(
    "/api/task_schedule/",
    {
      page: state.page,
      size: state.size,
      filter: {
        name: state.keyword || undefined,
        schedule_status: status || undefined,
        schedule_type: type || undefined,
      },
    },
  );
  const policies = useList<PolicyItem>("/api/policy/", { page: 1, size: 100, filter: {} });

  const afterChange = () => {
    setSelected(new Set());
    void invalidate("/api/task_schedule/");
  };

  const batch = useAction(
    (vars: { kind: "stop" | "recover" | "delete"; ids: string[] }) =>
      http.post(`/api/task_schedule/${vars.kind === "delete" ? "delete" : vars.kind}/`, { _id: vars.ids }),
    {
      success: (_result, vars) =>
        vars.kind === "delete" ? `已删除 ${vars.ids.length} 个计划任务` : "已更新计划任务状态",
      error: "操作失败",
      onSuccess: () => {
        setAsk(null);
        afterChange();
      },
    },
  );

  const create = useAction(async () => {
    const payload: Record<string, string> = {
      name: form.name.trim(),
      target: form.target.trim(),
      schedule_type: form.schedule_type,
      policy_id: form.policy_id,
      task_tag: "task",
    };
    if (form.schedule_type === "recurrent_scan") payload.cron = form.cron.trim();
    // datetime-local 的值是 "YYYY-MM-DDTHH:MM"，后端要 "YYYY-MM-DD HH:MM:SS"
    else payload.start_date = form.start_date.replace("T", " ") + ":00";
    return await http.post("/api/task_schedule/", payload);
  }, {
    success: "计划任务已创建",
    error: "创建失败",
    onSuccess: () => {
      setCreateOpen(false);
      setForm(EMPTY_FORM);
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

  const columns: Column<TaskScheduleItem>[] = [
    {
      key: "name",
      title: "名称",
      render: (row) => <span className="xl-cell-main">{row.name}</span>,
    },
    {
      key: "target",
      title: "目标",
      mono: true,
      render: (row) => (
        <span className="u-truncate" style={{ maxWidth: 240 }} title={row.target}>
          {row.target}
        </span>
      ),
    },
    { key: "policy_name", title: "策略", render: (row) => <span className="u-dim">{row.policy_name || "—"}</span> },
    {
      key: "schedule_type",
      title: "类型",
      render: (row) =>
        row.schedule_type === "future_scan" ? (
          <Tag title={row.start_date || undefined}>定时单次</Tag>
        ) : (
          <Tag title={row.cron}>周期 · {row.cron}</Tag>
        ),
    },
    {
      key: "next_run_date",
      title: "下次执行",
      mono: true,
      render: (row) => <span className={row.status === "scheduled" ? "" : "u-dim"}>{row.next_run_date || "—"}</span>,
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
        const view = STATUS_VIEW[row.status] ?? { tone: "dim" as const, label: row.status, pulse: false };
        return (
          <StatusDot tone={view.tone} pulse={view.pulse}>
            {view.label}
          </StatusDot>
        );
      },
    },
  ];

  return (
    <div className="xl-page">
      <PageHead
        title="计划任务"
        sub="按 Cron 周期或指定时间自动下发扫描任务，由调度器负责触发。"
        actions={
          canWrite ? (
            <Button variant="primary" onClick={() => setCreateOpen(true)}>
              <Plus size={14} /> 新建计划任务
            </Button>
          ) : undefined
        }
      />

      <div className="filters">
        <Segmented
          value={status}
          options={[{ key: "", label: "全部" }, ...STATUS_FILTERS]}
          onChange={(value) => {
            state.setExtra({ status: value || null });
            state.setPage(1);
          }}
        />
        <Segmented
          value={type}
          options={[
            { key: "", label: "全部类型" },
            { key: "recurrent_scan", label: "周期" },
            { key: "future_scan", label: "定时单次" },
          ]}
          onChange={(value) => {
            state.setExtra({ type: value || null });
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
              disabled={[...selected].every((id) => list.items.find((item) => item._id === id)?.status !== "scheduled")}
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
        <Table<TaskScheduleItem>
          columns={columns}
          rows={list.items}
          rowKey={(row) => row._id}
          loading={list.isLoading}
          error={list.error}
          onRetry={() => void list.refetch()}
          empty={<Empty>没有匹配的计划任务</Empty>}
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
          if (!open) setForm(EMPTY_FORM);
        }}
        title="新建计划任务"
        description="到点后按所选策略自动创建扫描任务"
        size="md"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setCreateOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={create.loading}
              disabled={
                !form.name.trim() ||
                !form.target.trim() ||
                !form.policy_id ||
                (form.schedule_type === "recurrent_scan" ? !form.cron.trim() : !form.start_date)
              }
              onClick={() => create.run()}
            >
              创建
            </Button>
          </>
        }
      >
        <div className="pw-form">
          <Field label="名称" required>
            <Input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="例如：门户季度巡检" />
          </Field>
          <Field label="目标" required hint="域名、IP 或 CIDR，逗号或换行分隔">
            <Textarea
              value={form.target}
              onChange={(event) => setForm({ ...form, target: event.target.value })}
              rows={4}
              placeholder={"demo-corp.example\n192.168.1.0/24"}
            />
          </Field>
          <Field label="执行方式">
            <Segmented
              value={form.schedule_type}
              options={[
                { key: "recurrent_scan", label: "周期执行" },
                { key: "future_scan", label: "定时单次" },
              ]}
              onChange={(value) => setForm({ ...form, schedule_type: value })}
            />
          </Field>
          {form.schedule_type === "recurrent_scan" ? (
            <Field label="Cron 表达式" required hint="分 时 日 月 周，例如 0 3 * * 1（每周一凌晨 3 点）">
              <Input value={form.cron} onChange={(event) => setForm({ ...form, cron: event.target.value })} mono />
            </Field>
          ) : (
            <Field label="开始时间" required hint="本地时间，需晚于当前时刻">
              <Input
                type="datetime-local"
                value={form.start_date}
                onChange={(event) => setForm({ ...form, start_date: event.target.value })}
              />
            </Field>
          )}
          <Field label="任务策略" required hint="到点后按这条策略的阶段配置执行">
            <Select value={form.policy_id} onChange={(event) => setForm({ ...form, policy_id: event.target.value })}>
              {policies.items.map((policy) => (
                <option key={policy._id} value={policy._id}>
                  {policy.name}
                </option>
              ))}
            </Select>
          </Field>
        </div>
      </Drawer>

      <ConfirmDialog
        open={ask !== null}
        onOpenChange={(open) => {
          if (!open) setAsk(null);
        }}
        title={
          ask?.kind === "delete"
            ? `删除 ${ask.ids.length} 个计划任务`
            : ask?.kind === "stop"
              ? "停止选中的计划任务"
              : "恢复选中的计划任务"
        }
        danger={ask?.kind === "delete"}
        confirmText={ask?.kind === "delete" ? "删除" : ask?.kind === "stop" ? "停止" : "恢复"}
        loading={busy}
        onConfirm={() => {
          if (ask) batch.run({ kind: ask.kind, ids: ask.ids });
        }}
      >
        {ask?.kind === "delete"
          ? "计划任务删除后不再触发；已生成的扫描任务保留。"
          : ask?.kind === "stop"
            ? "停止后不再按计划触发，之后可以恢复。"
            : "恢复后重新按计划触发。"}
      </ConfirmDialog>
    </div>
  );
}
