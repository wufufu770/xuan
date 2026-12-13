/** 变化历史：持续监控每轮与上次快照的资产对比（新增/消失/变化/证书临期），可展开看明细。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";

import {
  Button,
  Drawer,
  Empty,
  PageHead,
  Panel,
  Select,
  Table,
  type Column,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { errorMessage, http } from "../lib/api";
import { useList } from "../lib/query";
import { fmtDate } from "../lib/format";
import type {
  DiffSection,
  DiffSectionSummary,
  MonitorDiffDetail,
  MonitorDiffItem,
  ScopeItem,
} from "../lib/types";

/** 维度展示名与后端 diff 键一一对应（app/services/asset_diff.py） */
const DIM_LABEL: Record<string, string> = {
  domains: "域名",
  ports: "端口",
  sites: "站点指纹",
  titles: "页面标题",
  certs: "证书",
  apps: "应用",
};
const DIM_ORDER = ["domains", "ports", "sites", "titles", "certs", "apps"];

function CountChips({ summary }: { summary: Record<string, DiffSectionSummary> }) {
  const chips: React.ReactNode[] = [];
  for (const dim of DIM_ORDER) {
    const section = summary[dim];
    if (!section) continue;
    const parts: React.ReactNode[] = [];
    if (section.added_total) parts.push(<b key="a" className="is-add">+{section.added_total}</b>);
    if (section.removed_total) parts.push(<b key="r" className="is-del">−{section.removed_total}</b>);
    if (section.changed_total) parts.push(<b key="c" className="is-chg">~{section.changed_total}</b>);
    if (section.expiring_total) parts.push(<b key="w" className="is-warn">!{section.expiring_total}</b>);
    if (parts.length) {
      chips.push(
        <span key={dim} className="diff-count">
          {DIM_LABEL[dim]} {parts}
        </span>,
      );
    }
  }
  if (!chips.length) return <span className="u-dim">—</span>;
  return <div className="diff-counts">{chips}</div>;
}

function SectionList({
  title,
  tone,
  items,
  total,
}: {
  title: string;
  tone: "add" | "del" | "chg" | "warn";
  items: string[];
  total?: number;
}) {
  if (!items.length && !total) return null;
  return (
    <div className="diff-list">
      <div className={`diff-list__head is-${tone}`}>
        {title}
        {total != null && total > items.length && <span className="u-dim">（共 {total} 项，仅存前 {items.length} 条）</span>}
      </div>
      {items.length ? (
        <ul className="diff-list__items">
          {items.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      ) : (
        <div className="diff-list__items u-dim">无</div>
      )}
    </div>
  );
}

function Section({ dim, section }: { dim: string; section: DiffSection }) {
  const keyed = section.changed != null || section.expiring != null;
  return (
    <div className="diff-section">
      <div className="diff-section__title">
        {DIM_LABEL[dim] ?? dim}
        <span className="u-dim">
          ＋{section.added_total} −{section.removed_total}
          {keyed ? ` ~${section.changed_total ?? 0}` : ""}
          {section.expiring != null ? ` !${section.expiring_total ?? 0}` : ""}
        </span>
      </div>
      <SectionList title="新增" tone="add" items={section.added} total={section.added_total} />
      <SectionList title="消失" tone="del" items={section.removed} total={section.removed_total} />
      {section.changed != null && (
        <SectionList title="变化" tone="chg" items={section.changed} total={section.changed_total} />
      )}
      {/* 证书键形如 host|到期时间|已过期/N天后到期，换行展示 */}
      {section.expiring != null && section.expiring.length > 0 && (
        <SectionList
          title="临期 / 过期"
          tone="warn"
          items={section.expiring.map((item) => item.replace("|", "　").replace("|", " · "))}
          total={section.expiring_total}
        />
      )}
    </div>
  );
}

export default function Changes() {
  useShellTitle("变化历史");

  const scopes = useList<ScopeItem>("/api/asset_scope/", { page: 1, size: 100, filter: {} });
  const [scopeId, setScopeId] = React.useState("");
  const [detailId, setDetailId] = React.useState("");

  const list = useQuery({
    queryKey: ["monitor-diff", scopeId],
    queryFn: ({ signal }) => {
      const query: Record<string, string> = { limit: "100" };
      if (scopeId) query.scope_id = scopeId;
      return http.get<{ items: MonitorDiffItem[] }>("/api/monitor_diff/list/", query, signal);
    },
    placeholderData: (previous) => previous,
    refetchOnWindowFocus: false,
  });

  const detail = useQuery({
    queryKey: ["monitor-diff-detail", detailId],
    queryFn: ({ signal }) =>
      http.get<{ diff: MonitorDiffDetail }>("/api/monitor_diff/detail/", { diff_id: detailId }, signal),
    enabled: detailId !== "",
  });

  const scopeName = (id?: string) =>
    scopes.items.find((scope) => scope._id === id)?.name ?? "—";

  const columns: Column<MonitorDiffItem>[] = [
    {
      key: "run_date",
      title: "时间",
      mono: true,
      render: (row) => <span className="u-dim">{fmtDate(row.run_date ?? "")}</span>,
    },
    {
      key: "target",
      title: "目标",
      mono: true,
      render: (row) => <span className="xl-cell-main">{row.target || row.scope_id || "—"}</span>,
    },
    {
      key: "scope",
      title: "资产组",
      render: (row) => <span className="u-dim">{scopeName(row.scope_id)}</span>,
    },
    {
      key: "run_number",
      title: "轮次",
      align: "right",
      render: (row) => <span className="u-num">第 {row.run_number ?? "?"} 轮</span>,
    },
    {
      key: "summary",
      title: "变化",
      render: (row) => <CountChips summary={row.summary ?? {}} />,
    },
    {
      key: "actions",
      title: "",
      align: "right",
      render: (row) => (
        <Button size="sm" onClick={() => setDetailId(row._id)}>
          明细
        </Button>
      ),
    },
  ];

  const detailDoc = detail.data?.diff;
  const sections = detailDoc ? DIM_ORDER.filter((dim) => detailDoc.diff?.[dim]) : [];

  return (
    <div className="xl-page">
      <PageHead
        title="变化历史"
        sub="持续监控每轮执行后与上次快照对比：新增 / 消失 / 变化落库，证书临期与关键变化推送告警；首次运行只建基线。"
        actions={
          <Button icon aria-label="刷新" onClick={() => void list.refetch()}>
            <RefreshCw size={14} />
          </Button>
        }
      />

      <Panel title="监控轮次">
        <div className="filters">
          <Select value={scopeId} onChange={(event) => setScopeId(event.target.value)}>
            <option value="">全部资产组</option>
            {scopes.items.map((scope) => (
              <option key={scope._id} value={scope._id}>
                {scope.name}
              </option>
            ))}
          </Select>
        </div>
        <Table<MonitorDiffItem>
          columns={columns}
          rows={list.data?.items ?? []}
          rowKey={(row) => row._id}
          loading={list.isPending}
          error={list.error ? errorMessage(list.error, "变化历史加载失败") : null}
          onRetry={() => void list.refetch()}
          empty={
            <Empty>
              还没有变化记录。计划任务跑过两轮以上、且资产确实发生变化后才会落库。
            </Empty>
          }
        />
      </Panel>

      <Drawer
        open={detailId !== ""}
        onOpenChange={(open) => {
          if (!open) setDetailId("");
        }}
        size="xl"
        title="变化明细"
      >
        {detail.isPending && <div className="u-dim">加载中…</div>}
        {detail.error && (
          <div className="u-dim">{errorMessage(detail.error, "明细加载失败")}</div>
        )}
        {detailDoc && (
          <div className="diff-detail">
            <div className="diff-meta">
              <span className="xl-cell-main">{detailDoc.target || "—"}</span>
              <span className="u-dim">
                {scopeName(detailDoc.scope_id)} · 第 {detailDoc.run_number ?? "?"} 轮 ·{" "}
                {fmtDate(detailDoc.run_date ?? "")}
              </span>
              {detailDoc.job_id && <span className="u-mono u-dim">job {detailDoc.job_id}</span>}
            </div>
            {sections.map((dim) => (
              <Section key={dim} dim={dim} section={detailDoc.diff[dim]} />
            ))}
            {sections.length === 0 && <Empty>这条记录没有可展示的变化。</Empty>}
          </div>
        )}
      </Drawer>
    </div>
  );
}
