/** 敏感接口：请求时聚合的结果（后端带缓存），以及识别规则的管理。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Plus, SlidersHorizontal, Trash2 } from "lucide-react";
import { Button, Drawer, Empty, ErrorState, Field, Input, LinkCell, Pager, Select, Switch, Table, type Column } from "../../ui";
import { useAuth } from "../../app/auth";
import { errorMessage, http, type Page, type Query } from "../../lib/api";
import { fmtNum, shortId } from "../../lib/format";
import { useAction } from "../../lib/query";
import type { ListState } from "../../lib/listState";
import { RecordDrawer, type FieldSpec } from "./RecordDrawer";

const PATH = "/api/sensitive_interface/";

interface TagRef {
  code: string;
  label: string;
  tone?: string;
}

export interface SensitiveItem {
  id: string;
  url: string;
  method?: string;
  task_id?: string;
  score?: number;
  confidence?: string;
  tags?: TagRef[];
  params?: string[];
  evidence?: string[];
  source?: string;
  sources?: string[];
  discovered_from?: string;
  discovered_at?: string;
  status_code?: number;
  response_title?: string;
  content_length?: number;
  verification_status?: string;
  entry_type?: string;
  [key: string]: unknown;
}

interface SensitivePage extends Page<SensitiveItem> {
  summary: { total: number; high: number; medium: number; low: number; sources?: Record<string, number>; tags?: Record<string, number> };
  scope: { type: string; name: string; targets?: string[]; task_count?: number };
  meta: { scanned_candidates?: number; cache_hit?: boolean; cache_ttl_seconds?: number };
}

interface Rule {
  id: string;
  keyword: string;
  tag_code: string;
  location: string;
  mode: string;
  weight: number;
  enabled: boolean;
  created_by?: string;
  create_date?: string;
  update_date?: string;
}

interface RuleList {
  items: Rule[];
  tag_catalog: TagRef[];
}

const CONFIDENCE_LABEL: Record<string, string> = { high: "高置信", medium: "中置信", low: "低置信" };
const LOCATION_LABEL: Record<string, string> = {
  all: "全部位置",
  domain: "域名",
  path: "路径",
  path_endpoint: "路径与端点",
  param: "参数",
  domain_path: "域名与路径",
  path_param: "路径与参数",
};
const MODE_LABEL: Record<string, string> = { contains: "包含", word: "整词", normalized: "归一化" };

const TONES = ["danger", "warning", "info", "primary", "neutral"];

function toneClass(tone?: string): string {
  return tone && TONES.includes(tone) ? `xl-tag xl-tag--${tone}` : "xl-tag";
}

function scoreClass(score: number | undefined): string {
  if (score === undefined) return "";
  if (score >= 70) return "score score--high";
  if (score >= 40) return "score score--mid";
  return "score score--low";
}

const FIELDS: FieldSpec[] = [
  { key: "url", label: "URL", mono: true },
  { key: "method", label: "方法" },
  { key: "score", label: "风险分" },
  { key: "confidence", label: "置信度", render: (value) => CONFIDENCE_LABEL[String(value)] ?? String(value) },
  { key: "tags", label: "标签", render: (value) => (Array.isArray(value) ? value.map((item) => (item as TagRef).label).join("、") : "—") },
  { key: "params", label: "命中参数", mono: true },
  { key: "evidence", label: "判定依据" },
  { key: "status_code", label: "状态码" },
  { key: "response_title", label: "响应标题" },
  { key: "content_length", label: "响应大小" },
  { key: "verification_status", label: "验证状态" },
  { key: "source", label: "来源" },
  { key: "discovered_from", label: "发现位置", mono: true },
  { key: "discovered_at", label: "发现时间" },
  { key: "task_id", label: "任务", render: (value) => (typeof value === "string" && value ? <Link to={`/tasks/${value}`} className="xl-table__cell-link u-mono">{shortId(value, 6)}</Link> : "—") },
];

function useRules(enabled: boolean) {
  return useQuery({
    queryKey: ["sensitive-rules"],
    queryFn: ({ signal }) => http.get<RuleList>(`${PATH}rules/`, undefined, signal),
    enabled,
  });
}

/** 识别规则管理 */
function RulesDrawer({ open, onOpenChange, onRulesChanged }: { open: boolean; onOpenChange: (open: boolean) => void; onRulesChanged: () => void }) {
  const { canWrite } = useAuth();
  const rules = useRules(open);
  const [form, setForm] = React.useState({ keyword: "", tag_code: "", location: "all", mode: "contains", weight: "20" });
  const empty = { keyword: "", tag_code: "", location: "all", mode: "contains", weight: "20" };

  const refresh = () => {
    void rules.refetch();
    onRulesChanged();
  };

  const add = useAction(
    () =>
      http.post(`${PATH}rules/`, {
        keyword: form.keyword.trim(),
        tag_code: form.tag_code,
        location: form.location,
        mode: form.mode,
        weight: Number(form.weight),
      }),
    {
      success: "规则已添加",
      error: "添加失败",
      onSuccess: () => {
        setForm(empty);
        refresh();
      },
    },
  );

  const toggle = useAction(
    (vars: { id: string; enabled: boolean }) => http.patch(`${PATH}rules/${vars.id}/`, { enabled: vars.enabled }),
    { success: null, error: "更新失败", onSuccess: () => void rules.refetch() },
  );

  const remove = useAction((id: string) => http.del(`${PATH}rules/${id}/`), {
    success: "规则已删除",
    error: "删除失败",
    onSuccess: refresh,
  });

  const catalog = rules.data?.tag_catalog ?? [];
  const columns: Column<Rule>[] = [
    { key: "keyword", title: "关键词", mono: true, render: (row) => <span className="xl-cell-main u-truncate" style={{ maxWidth: 240 }} title={row.keyword}>{row.keyword}</span> },
    { key: "tag_code", title: "标签", render: (row) => { const tag = catalog.find((item) => item.code === row.tag_code); return <span className={toneClass(tag?.tone)}>{tag?.label ?? row.tag_code}</span>; } },
    { key: "location", title: "匹配位置", render: (row) => LOCATION_LABEL[row.location] ?? row.location },
    { key: "mode", title: "方式", render: (row) => MODE_LABEL[row.mode] ?? row.mode },
    { key: "weight", title: "权重", align: "right", render: (row) => <span className="u-num">{row.weight}</span> },
    {
      key: "enabled",
      title: "启用",
      render: (row) =>
        canWrite ? (
          <span onClick={(event) => event.stopPropagation()}>
            <Switch checked={row.enabled} onCheckedChange={(checked) => toggle.runQuiet({ id: row.id, enabled: checked })} aria-label="启用或停用规则" />
          </span>
        ) : (
          <span className="u-muted">{row.enabled ? "是" : "否"}</span>
        ),
    },
    {
      key: "actions",
      title: "",
      width: 52,
      render: (row) =>
        canWrite ? (
          <Button size="sm" variant="ghost" icon aria-label="删除规则" onClick={() => remove.run(row.id).catch(() => undefined)}>
            <Trash2 size={14} />
          </Button>
        ) : null,
    },
  ];

  return (
    <Drawer
      open={open}
      onOpenChange={onOpenChange}
      title="敏感接口识别规则"
      description="规则改动后，下一次查询即生效"
      size="xl"
    >
      <div className="xl-section">
        {canWrite && (
          <form
            className="rule-form"
            onSubmit={(event) => {
              event.preventDefault();
              if (!form.keyword.trim() || !form.tag_code) return;
              add.run().catch(() => undefined);
            }}
          >
            <Field label="关键词" required>
              <Input mono value={form.keyword} onChange={(event) => setForm((prev) => ({ ...prev, keyword: event.target.value }))} placeholder="例如 /actuator/env" maxLength={64} />
            </Field>
            <Field label="标签" required>
              <Select value={form.tag_code} onChange={(event) => setForm((prev) => ({ ...prev, tag_code: event.target.value }))}>
                <option value="">选择标签</option>
                {catalog.map((tag) => (
                  <option key={tag.code} value={tag.code}>
                    {tag.label}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="匹配位置">
              <Select value={form.location} onChange={(event) => setForm((prev) => ({ ...prev, location: event.target.value }))}>
                {Object.entries(LOCATION_LABEL).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="匹配方式">
              <Select value={form.mode} onChange={(event) => setForm((prev) => ({ ...prev, mode: event.target.value }))}>
                {Object.entries(MODE_LABEL).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="权重">
              <Select value={form.weight} onChange={(event) => setForm((prev) => ({ ...prev, weight: event.target.value }))}>
                <option value="5">5</option>
                <option value="10">10</option>
                <option value="20">20</option>
              </Select>
            </Field>
            <Button variant="primary" type="submit" loading={add.loading} disabled={!form.keyword.trim() || !form.tag_code}>
              <Plus size={14} /> 添加
            </Button>
          </form>
        )}

        {rules.error ? (
          <ErrorState message={errorMessage(rules.error, "规则加载失败")} onRetry={() => void rules.refetch()} />
        ) : (
          <Table
            columns={columns}
            rows={rules.data?.items ?? []}
            rowKey={(row) => row.id}
            loading={rules.isPending}
            empty="还没有自定义规则"
          />
        )}
      </div>
    </Drawer>
  );
}

export function SensitivePanel({ state, scopeQuery }: { state: ListState; scopeQuery?: Query }) {
  const { canWrite } = useAuth();
  const [detail, setDetail] = React.useState<SensitiveItem | null>(null);
  const [rulesOpen, setRulesOpen] = React.useState(false);
  const rules = useRules(true);
  const catalog = rules.data?.tag_catalog ?? [];

  const params: Query = {
    ...scopeQuery,
    ...(state.keyword ? { q: state.keyword } : {}),
    ...(state.extra.confidence ? { confidence: state.extra.confidence } : {}),
    ...(state.extra.tag ? { tag: state.extra.tag } : {}),
    ...(state.extra.source ? { source: state.extra.source } : {}),
    order: state.extra.order || "-score",
    page: state.page,
    size: Math.min(state.size, 500),
  };

  const query = useQuery({
    queryKey: ["list", PATH, params],
    queryFn: ({ signal }) => http.get<SensitivePage>(PATH, params, signal),
    retry: false,
  });
  const data = query.data;
  const items = data?.items ?? [];
  const error = query.error ? errorMessage(query.error, "加载失败") : null;

  const columns: Column<SensitiveItem>[] = [
    {
      key: "score",
      title: "风险分",
      align: "right",
      render: (row) => (typeof row.score === "number" ? <span className={scoreClass(row.score)}>{row.score}</span> : <span className="u-dim">—</span>),
    },
    {
      key: "confidence",
      title: "置信度",
      render: (row) => <span className="u-muted">{CONFIDENCE_LABEL[row.confidence ?? ""] ?? row.confidence ?? "—"}</span>,
    },
    {
      key: "tags",
      title: "标签",
      render: (row) =>
        row.tags?.length ? (
          <span className="xl-tags">
            {row.tags.slice(0, 3).map((tag) => (
              <span key={tag.code} className={toneClass(tag.tone)}>
                {tag.label}
              </span>
            ))}
            {row.tags.length > 3 && <span className="xl-tag">+{row.tags.length - 3}</span>}
          </span>
        ) : (
          <span className="u-dim">—</span>
        ),
    },
    { key: "method", title: "方法", render: (row) => <span className="u-mono">{row.method ?? "—"}</span> },
    {
      key: "url",
      title: "URL",
      mono: true,
      render: (row) => (
        <LinkCell onClick={() => setDetail(row)}>
          <span className="xl-cell-main u-truncate" style={{ maxWidth: 460 }} title={row.url}>
            {row.url}
          </span>
        </LinkCell>
      ),
    },
    { key: "status_code", title: "状态码", align: "right", render: (row) => <span className="u-num u-muted">{row.status_code ?? "—"}</span> },
    { key: "source", title: "来源", render: (row) => <span className="u-muted">{row.source ?? "—"}</span> },
    {
      key: "task_id",
      title: "任务",
      render: (row) =>
        typeof row.task_id === "string" && row.task_id ? (
          <Link to={`/tasks/${row.task_id}`} className="xl-table__cell-link u-mono" title={row.task_id}>
            {shortId(row.task_id, 6)}
          </Link>
        ) : (
          <span className="u-dim">—</span>
        ),
    },
  ];

  return (
    <div className="xl-section">
      {data && (
        <div className="stat-grid">
          <div className="stat">
            <span className="stat__label">高风险</span>
            <span className="stat__value stat__value--accent">{fmtNum(data.summary.high)}</span>
            <span className="stat__foot">风险分 70 及以上</span>
          </div>
          <div className="stat">
            <span className="stat__label">中风险</span>
            <span className="stat__value">{fmtNum(data.summary.medium)}</span>
            <span className="stat__foot">风险分 40 到 69</span>
          </div>
          <div className="stat">
            <span className="stat__label">低风险</span>
            <span className="stat__value">{fmtNum(data.summary.low)}</span>
            <span className="stat__foot">风险分 40 以下</span>
          </div>
          <div className="stat">
            <span className="stat__label">合计</span>
            <span className="stat__value">{fmtNum(data.summary.total)}</span>
            <span className="stat__foot">{data.scope?.name}</span>
          </div>
        </div>
      )}

      <div className="filters">
        <Input
          className="w-lg"
          value={state.keywordInput}
          onChange={(event) => state.setKeywordInput(event.target.value)}
          placeholder="搜索 URL、参数或证据"
          spellCheck={false}
        />
        <Select
          className="w-sm"
          aria-label="置信度"
          value={state.extra.confidence ?? ""}
          onChange={(event) => state.setExtra({ confidence: event.target.value || null })}
        >
          <option value="">置信度</option>
          <option value="high">高置信</option>
          <option value="medium">中置信</option>
          <option value="low">低置信</option>
        </Select>
        <Select
          className="w-md"
          aria-label="标签"
          value={state.extra.tag ?? ""}
          onChange={(event) => state.setExtra({ tag: event.target.value || null })}
        >
          <option value="">全部标签</option>
          {catalog.map((tag) => (
            <option key={tag.code} value={tag.code}>
              {tag.label}
            </option>
          ))}
        </Select>
        <Select
          className="w-sm"
          aria-label="来源"
          value={state.extra.source ?? ""}
          onChange={(event) => state.setExtra({ source: event.target.value || null })}
        >
          <option value="">全部来源</option>
          {["URL", "WIH", "入口", "目录扫描"].map((source) => (
            <option key={source} value={source}>
              {source}
            </option>
          ))}
        </Select>
        <Select
          className="w-sm"
          aria-label="排序"
          value={state.extra.order ?? ""}
          onChange={(event) => state.setExtra({ order: event.target.value || null })}
        >
          <option value="">按风险分</option>
          <option value="-discovered_at">最新发现</option>
          <option value="url">按 URL</option>
        </Select>
        <span className="u-grow" />
        {data?.meta?.cache_hit === false && data.meta.scanned_candidates !== undefined && (
          <span className="u-dim u-num">本次扫描 {fmtNum(data.meta.scanned_candidates)} 条候选</span>
        )}
        {canWrite && (
          <Button size="sm" onClick={() => setRulesOpen(true)}>
            <SlidersHorizontal size={13} /> 识别规则
          </Button>
        )}
      </div>

      {error ? (
        <ErrorState message={error} onRetry={() => void query.refetch()} />
      ) : (
        <>
          {query.isPending && (
            <div className="xl-inline-note xl-inline-note--info">
              首次查询需要扫描已有的 URL 与线索记录，可能要等一会儿；之后会走缓存。
            </div>
          )}
          <Table
            columns={columns}
            rows={items}
            rowKey={(row) => row.id}
            loading={query.isPending}
            empty={<Empty>没有发现敏感接口</Empty>}
          />
          <Pager page={data?.page ?? state.page} size={data?.size ?? state.size} total={data?.total ?? 0} onPageChange={state.setPage} onSizeChange={undefined} />
        </>
      )}

      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title="敏感接口"
        subtitle={detail ? `${detail.score ?? "—"} 分 · ${CONFIDENCE_LABEL[detail.confidence ?? ""] ?? ""}` : undefined}
        record={detail}
        fields={FIELDS}
        size="lg"
      />
      <RulesDrawer
        open={rulesOpen}
        onOpenChange={setRulesOpen}
        onRulesChanged={() => void query.refetch()}
      />
    </div>
  );
}
