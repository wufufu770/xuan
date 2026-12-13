/** 运行状态：Web / Mongo / 消息队列 / 执行 Worker / 调度器连通性，队列积压与近期任务健康。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";

import { Empty, PageHead, Panel, StatusDot, Table, type Column } from "../ui";
import { useShellTitle } from "../app/Shell";
import { errorMessage, http } from "../lib/api";
import { fmtDate } from "../lib/format";
import type { RuntimeQueueDepth, RuntimeView } from "../lib/types";

interface ComponentCard {
  key: string;
  name: string;
  ok: boolean | null;
  detail: string;
}

function components(data: RuntimeView | undefined): ComponentCard[] {
  const workerCount = data?.workers.length ?? 0;
  const queueRows = Object.entries(data?.queues ?? {});
  const queueDown = data?.broker_ok && queueRows.some(([, v]) => v === null);
  return [
    { key: "web", name: "Web 服务", ok: true, detail: "gunicorn · 正在响应本页请求" },
    {
      key: "mongo",
      name: "MongoDB",
      ok: data ? data.mongo_ok : null,
      detail: data?.mongo_ok ? "资产与任务数据读写正常" : "无法连接，资产接口将不可用",
    },
    {
      key: "broker",
      name: "消息队列",
      ok: data ? data.broker_ok : null,
      detail: data?.broker_ok ? "RabbitMQ 可达，任务投递通道正常" : "无法连接，新任务无法派发",
    },
    {
      key: "worker",
      name: "执行 Worker",
      ok: data ? workerCount > 0 : null,
      detail: workerCount
        ? `${workerCount} 个在线：${data?.workers.map((worker) => worker.name).join("、")}`
        : "无在线 worker，任务会停在等待执行",
    },
    {
      key: "scheduler",
      name: "调度器",
      ok: data ? !queueDown && (data.scheduler?.schedule_running ?? 0) >= 0 : null,
      detail: data
        ? `计划任务 ${data.scheduler?.schedule_running ?? 0} 个待跑 · 监控任务 ${data.scheduler?.monitor_running ?? 0} 个 · 派发失败 ${data.scheduler?.dispatch_errors ?? 0}`
        : "加载中",
    },
  ];
}

export default function Runtime() {
  useShellTitle("运行状态");

  const view = useQuery({
    queryKey: ["runtime"],
    queryFn: ({ signal }) => http.get<RuntimeView>("/api/stats/runtime/", {}, signal),
    refetchInterval: 10000,
    refetchOnWindowFocus: false,
  });

  const data = view.data;
  const cards = components(data);

  const queueRows = React.useMemo(
    () => Object.entries(data?.queues ?? {}).map(([name, depth]) => ({ name, depth })),
    [data],
  );

  const queueColumns: Column<{ name: string; depth: RuntimeQueueDepth | null }>[] = [
    { key: "name", title: "队列", mono: true, render: (row) => <span className="xl-cell-main">{row.name}</span> },
    {
      key: "messages",
      title: "积压",
      align: "right",
      render: (row) =>
        row.depth ? (
          <span className="u-num" style={row.depth.messages > 100 ? { color: "var(--amber)" } : undefined}>
            {row.depth.messages}
          </span>
        ) : (
          <span className="u-dim">查询失败</span>
        ),
    },
    {
      key: "consumers",
      title: "消费者",
      align: "right",
      render: (row) =>
        row.depth ? (
          <span className="u-num" style={row.depth.consumers === 0 ? { color: "var(--rose)" } : undefined}>
            {row.depth.consumers}
          </span>
        ) : (
          <span className="u-dim">—</span>
        ),
    },
    {
      key: "state",
      title: "状态",
      render: (row) => {
        if (!row.depth) return <StatusDot tone="rose">异常</StatusDot>;
        if (row.depth.consumers === 0) return <StatusDot tone="amber">无人消费</StatusDot>;
        return <StatusDot tone="jade">正常</StatusDot>;
      },
    },
  ];

  const health = data?.health;
  const tasks = health?.tasks_recent;
  const severity = (health?.vuln_by_severity ?? {}) as Record<string, number>;
  const severityRows = Object.entries(severity).filter(([, n]) => n > 0);

  return (
    <div className="xl-page">
      <PageHead
        title="运行状态"
        sub="平台自身组件的连通性、执行队列积压与近期任务健康；数据每 10 秒自动刷新。"
      />

      <div className="rt-grid">
        {cards.map((card) => (
          <div key={card.key} className="panel rt-card">
            <StatusDot
              tone={card.ok === null ? "dim" : card.ok ? "jade" : "rose"}
              pulse={card.ok === false}
            >
              {card.name}
            </StatusDot>
            <div className="rt-card__detail">{card.detail}</div>
          </div>
        ))}
      </div>

      <Panel title="执行队列">
        <Table<{ name: string; depth: RuntimeQueueDepth | null }>
          columns={queueColumns}
          rows={queueRows}
          rowKey={(row) => row.name}
          loading={view.isPending}
          error={view.error ? errorMessage(view.error, "运行状态加载失败") : null}
          onRetry={() => void view.refetch()}
          empty={<Empty>没有队列数据。消息队列未连接时这里为空。</Empty>}
        />
      </Panel>

      <div className="rt-row">
        <Panel title="近期任务健康">
          {tasks ? (
            <div className="rt-health">
              <div className="bar__track bar--tall-inner">
                <div
                  className="bar__fill bar__fill--jade"
                  style={{ width: `${Math.round((tasks.success_rate ?? 0) * 100)}%` }}
                />
              </div>
              <div className="rt-health__nums">
                <span>近 {tasks.sample} 个任务</span>
                <span className="u-dim">完成 {tasks.done}</span>
                <span className="u-dim" style={{ color: tasks.error ? "var(--rose)" : undefined }}>
                  失败 {tasks.error}
                </span>
                <span>
                  成功率 {tasks.success_rate == null ? "—" : `${Math.round(tasks.success_rate * 100)}%`}
                </span>
              </div>
              <div className="rt-health__extras">
                <span className="u-dim">活跃 API Token：{health?.api_token_active ?? "—"}</span>
                <span className="u-dim">
                  风鸟凭证：
                  {health?.fengniao_token?.configured
                    ? health.fengniao_token.expires_in_hours != null
                      ? `有效，约剩 ${health.fengniao_token.expires_in_hours} 小时`
                      : "已配置"
                    : "未配置"}
                </span>
                {severityRows.length > 0 && (
                  <span className="u-dim">
                    漏洞严重度：
                    {severityRows.map(([key, count]) => `${key} ${count}`).join(" · ")}
                  </span>
                )}
              </div>
            </div>
          ) : (
            <div className="u-dim">{view.isPending ? "加载中…" : "暂无健康数据"}</div>
          )}
        </Panel>

        <Panel title="近期失败任务">
          {(data?.recent_errors ?? []).length > 0 ? (
            <div className="rt-errors">
              {data?.recent_errors?.map((item, index) => (
                <div key={`${item.name}-${index}`} className="rt-error">
                  <span className="xl-cell-main">{item.name || "未命名任务"}</span>
                  <span className="u-dim u-mono">{item.target}</span>
                  <span className="u-dim">{fmtDate(item.end_time ?? "")}</span>
                  {item.reason && <span className="rt-error__reason">{item.reason}</span>}
                </div>
              ))}
            </div>
          ) : (
            <div className="u-dim">{view.isPending ? "加载中…" : "近期没有失败任务。"}</div>
          )}
        </Panel>
      </div>
    </div>
  );
}
