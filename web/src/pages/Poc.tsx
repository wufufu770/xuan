/** POC 库：nuclei 模板的导入/启停/试跑/删除，命中结果一览。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { FlaskConical, Trash2, Upload } from "lucide-react";

import {
  Button,
  Drawer,
  Empty,
  Field,
  Input,
  PageHead,
  Panel,
  Select,
  StatusDot,
  Switch,
  Table,
  Tag,
  type Column,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { errorMessage, http } from "../lib/api";
import { useAction } from "../lib/query";
import { fmtDate } from "../lib/format";
import type { PocHit, PocStats, PocTemplate } from "../lib/types";

const SEVERITY_TONE: Record<string, "rose" | "amber" | "azure" | "dim"> = {
  critical: "rose",
  high: "rose",
  medium: "amber",
  low: "azure",
  info: "dim",
};
const SEVERITY_LABEL: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "信息",
};

function SeverityBadge({ severity }: { severity: string }) {
  return (
    <StatusDot tone={SEVERITY_TONE[severity] ?? "dim"}>
      {SEVERITY_LABEL[severity] ?? severity}
    </StatusDot>
  );
}

/** 导入抽屉：粘贴 YAML，或填服务器目录批量导入 */
function ImportDrawer({
  open,
  onOpenChange,
  onDone,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onDone: () => void;
}) {
  const [content, setContent] = React.useState("");
  const [dirPath, setDirPath] = React.useState("");

  const addOne = useAction(async () => {
    return http.post<{ created: boolean }>("/api/poc/add/", {
      content: content.trim(),
    });
  }, {
    success: (result) => (result.created ? "模板已导入" : "同 id 模板已更新"),
    error: "导入失败",
    onSuccess: () => {
      setContent("");
      onDone();
      onOpenChange(false);
    },
  });

  const importDir = useAction(async () => {
    return http.post<{ imported: number; updated: number; failed: number }>(
      "/api/poc/import_dir/",
      { path: dirPath.trim() },
    );
  }, {
    success: (result) =>
      `导入完成：新增 ${result.imported} · 更新 ${result.updated} · 失败 ${result.failed}`,
    error: "目录导入失败",
    onSuccess: () => {
      setDirPath("");
      onDone();
      onOpenChange(false);
    },
  });

  return (
    <Drawer open={open} onOpenChange={onOpenChange} size="lg" title="导入模板">
      <Field
        label="模板 YAML"
        hint="粘贴 nuclei 模板全文；必须包含 id 与 info.name，同 id 再导入会覆盖更新"
      >
        <textarea
          className="xl-input u-mono poc-yaml-input"
          value={content}
          placeholder={"id: my-template\ninfo:\n  name: 漏洞名称\n  severity: high\n  tags:\n    - exposure\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/path\"\n    matchers:\n      - type: word\n        words:\n          - \"关键字\""}
          onChange={(event) => setContent(event.target.value)}
          rows={14}
          spellCheck={false}
        />
      </Field>
      <div style={{ marginTop: 12 }}>
        <Button
          variant="primary"
          loading={addOne.loading}
          disabled={!content.trim()}
          onClick={() => addOne.run()}
        >
          <Upload size={14} /> 导入模板
        </Button>
      </div>

      <div className="poc-divider">或</div>

      <Field
        label="从服务器目录导入"
        hint="容器内可达的目录，递归导入其中所有 .yaml / .yml 模板（例如挂载进容器的官方模板库）"
      >
        <Input
          value={dirPath}
          placeholder="/opt/ARL/data/nuclei-templates"
          onChange={(event) => setDirPath(event.target.value)}
        />
      </Field>
      <div style={{ marginTop: 12 }}>
        <Button loading={importDir.loading} disabled={!dirPath.trim()} onClick={() => importDir.run()}>
          批量导入目录
        </Button>
      </div>
    </Drawer>
  );
}

/** 试跑抽屉：单模板对目标实时验证 */
function TestDrawer({
  template,
  onClose,
}: {
  template: PocTemplate | null;
  onClose: () => void;
}) {
  const [target, setTarget] = React.useState("");
  const [findings, setFindings] = React.useState<
    Array<{ severity: string; template_id: string; name?: string; matched_at?: string }> | null
  >(null);

  React.useEffect(() => {
    if (template) {
      setTarget("");
      setFindings(null);
    }
  }, [template]);

  const runTest = useAction(async () => {
    const result = await http.post<{
      findings: Array<{ severity: string; template_id: string; name?: string; matched_at?: string }>;
    }>("/api/poc/test/", { id: template?._id, target: target.trim() });
    return result;
  }, {
    success: null,
    error: "试跑失败",
    onSuccess: (result) => setFindings(result.findings ?? []),
  });

  return (
    <Drawer open={template !== null} onOpenChange={(open) => { if (!open) onClose(); }} size="lg" title="模板试跑">
      {template && (
        <div className="poc-test">
          <div className="poc-test__template">
            <StatusDot tone={SEVERITY_TONE[template.severity] ?? "dim"}>
              {SEVERITY_LABEL[template.severity] ?? template.severity}
            </StatusDot>
            <span className="u-mono">{template.template_id}</span>
            <span className="u-dim">{template.name}</span>
          </div>
          <Field label="目标 URL" hint="例如 https://example.com —— 试跑上限 100 秒，超时即失败">
            <Input
              value={target}
              placeholder="https://example.com"
              onChange={(event) => setTarget(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter" && target.trim()) runTest.run();
              }}
            />
          </Field>
          <Button
            variant="primary"
            loading={runTest.loading}
            disabled={!target.trim()}
            onClick={() => runTest.run()}
          >
            开始试跑
          </Button>
          {findings !== null && (
            <div className="poc-test__result">
              {findings.length === 0 ? (
                <span className="u-dim">未命中。</span>
              ) : (
                findings.map((item, index) => (
                  <div key={index} className="poc-test__hit">
                    <SeverityBadge severity={item.severity} />
                    <span className="u-mono">{item.matched_at || item.template_id}</span>
                  </div>
                ))
              )}
            </div>
          )}
          {runTest.loading && <div className="u-dim" style={{ marginTop: 10 }}>nuclei 运行中…</div>}
        </div>
      )}
    </Drawer>
  );
}

/** 详情抽屉：模板 YAML 原文 */
function DetailDrawer({
  detailId,
  onClose,
}: {
  detailId: string;
  onClose: () => void;
}) {
  const detail = useQuery({
    queryKey: ["poc-detail", detailId],
    queryFn: ({ signal }) =>
      http.get<{ template: PocTemplate; yaml: string }>("/api/poc/detail/", { id: detailId }, signal),
    enabled: detailId !== "",
  });

  return (
    <Drawer open={detailId !== ""} onOpenChange={(open) => { if (!open) onClose(); }} size="xl" title="模板详情">
      {detail.isPending && <div className="u-dim">加载中…</div>}
      {detail.error && <div className="u-dim">{errorMessage(detail.error, "加载失败")}</div>}
      {detail.data && (
        <div className="poc-detail">
          <div className="poc-test__template">
            <StatusDot tone={SEVERITY_TONE[detail.data.template.severity] ?? "dim"}>
              {SEVERITY_LABEL[detail.data.template.severity] ?? detail.data.template.severity}
            </StatusDot>
            <span className="u-mono">{detail.data.template.template_id}</span>
            <span>{detail.data.template.name}</span>
          </div>
          {detail.data.template.description && (
            <div className="u-dim">{detail.data.template.description}</div>
          )}
          {(detail.data.template.cve_ids ?? []).length > 0 && (
            <div className="u-dim">CVE：{(detail.data.template.cve_ids ?? []).join(", ")}</div>
          )}
          {detail.data.template.tags.length > 0 && (
            <div className="poc-tags">
              {detail.data.template.tags.map((tag) => (
                <Tag key={tag}>{tag}</Tag>
              ))}
            </div>
          )}
          <pre className="poc-yaml-view u-mono">{detail.data.yaml || "（文件读取失败）"}</pre>
        </div>
      )}
    </Drawer>
  );
}

export default function Poc() {
  useShellTitle("POC 库");
  const { canWrite } = useAuth();

  const stats = useQuery({
    queryKey: ["poc-stats"],
    queryFn: ({ signal }) => http.get<PocStats>("/api/poc/stats/", {}, signal),
    refetchOnWindowFocus: false,
  });
  const engine = useQuery({
    queryKey: ["poc-binary"],
    queryFn: ({ signal }) =>
      http.get<{ available: boolean; version: string }>("/api/poc/binary/", {}, signal),
    refetchOnWindowFocus: false,
  });
  const [keyword, setKeyword] = React.useState("");
  const [severity, setSeverity] = React.useState("");
  const [tag, setTag] = React.useState("");
  const [enabledFilter, setEnabledFilter] = React.useState("");

  const list = useQuery({
    queryKey: ["poc-list", keyword, severity, tag, enabledFilter],
    queryFn: ({ signal }) => {
      const query: Record<string, string> = { limit: "200" };
      if (keyword.trim()) query.keyword = keyword.trim();
      if (severity) query.severity = severity;
      if (tag) query.tag = tag;
      if (enabledFilter) query.enabled = enabledFilter;
      return http.get<{ items: PocTemplate[]; total: number }>("/api/poc/list/", query, signal);
    },
    placeholderData: (previous) => previous,
    refetchOnWindowFocus: false,
  });

  const hits = useQuery({
    queryKey: ["poc-hits"],
    queryFn: ({ signal }) =>
      http.get<{ items: PocHit[]; total: number }>("/api/poc/hits/", { limit: "30" }, signal),
    refetchOnWindowFocus: false,
  });

  const refresh = React.useCallback(() => {
    void list.refetch();
    void stats.refetch();
  }, [list, stats]);

  const [importOpen, setImportOpen] = React.useState(false);
  const [testTemplate, setTestTemplate] = React.useState<PocTemplate | null>(null);
  const [detailId, setDetailId] = React.useState("");

  const toggle = useAction(async (vars: { id: string; enabled: boolean }) => {
    await http.post("/api/poc/set_enable/", vars);
  }, {
    success: (_result, vars) => (vars.enabled ? "已启用" : "已停用"),
    error: "操作失败",
    onSuccess: () => refresh(),
  });

  const remove = useAction(async (vars: { id: string; template_id: string }) => {
    await http.post("/api/poc/delete/", { ids: [vars.id] });
  }, {
    success: (_result, vars) => `已删除 ${vars.template_id}`,
    error: "删除失败",
    onSuccess: () => refresh(),
  });

  const columns: Column<PocTemplate>[] = [
    {
      key: "template_id",
      title: "模板 ID",
      mono: true,
      render: (row) => <span className="xl-cell-main">{row.template_id}</span>,
    },
    { key: "name", title: "名称" },
    {
      key: "severity",
      title: "等级",
      render: (row) => <SeverityBadge severity={row.severity} />,
    },
    {
      key: "tags",
      title: "标签",
      render: (row) =>
        row.tags.length ? (
          <div className="poc-tags">
            {row.tags.slice(0, 4).map((item) => (
              <Tag key={item}>{item}</Tag>
            ))}
            {row.tags.length > 4 && <span className="u-dim">+{row.tags.length - 4}</span>}
          </div>
        ) : (
          <span className="u-dim">—</span>
        ),
    },
    {
      key: "update_date",
      title: "更新时间",
      render: (row) => <span className="u-dim">{fmtDate(row.update_date ?? "")}</span>,
    },
    {
      key: "enabled",
      title: "参与扫描",
      render: (row) =>
        canWrite ? (
          <Switch
            checked={row.enabled}
            onCheckedChange={(checked) => toggle.run({ id: row._id, enabled: checked })}
          />
        ) : (
          <StatusDot tone={row.enabled ? "jade" : "dim"}>{row.enabled ? "启用" : "停用"}</StatusDot>
        ),
    },
    {
      key: "actions",
      title: "",
      align: "right",
      render: (row) => (
        <div className="u-row" style={{ gap: 6, justifyContent: "flex-end" }}>
          {canWrite && (
            <Button size="sm" onClick={() => setTestTemplate(row)}>
              试跑
            </Button>
          )}
          <Button size="sm" variant="ghost" onClick={() => setDetailId(row._id)}>
            详情
          </Button>
          {canWrite && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                if (window.confirm(`删除模板 ${row.template_id}？`)) {
                  remove.run({ id: row._id, template_id: row.template_id });
                }
              }}
            >
              <Trash2 size={13} />
            </Button>
          )}
        </div>
      ),
    },
  ];

  const hitColumns: Column<PocHit>[] = [
    {
      key: "severity",
      title: "等级",
      render: (row) => <SeverityBadge severity={row.severity} />,
    },
    {
      key: "template_id",
      title: "模板",
      mono: true,
      render: (row) => <span className="xl-cell-main">{row.template_id || "—"}</span>,
    },
    { key: "name", title: "名称" },
    {
      key: "matched_at",
      title: "命中地址",
      mono: true,
      render: (row) => <span className="u-dim u-truncate">{row.matched_at || row.target || "—"}</span>,
    },
    {
      key: "task_id",
      title: "任务",
      mono: true,
      render: (row) => <span className="u-dim">{row.task_id}</span>,
    },
    {
      key: "create_date",
      title: "时间",
      render: (row) => <span className="u-dim">{fmtDate(row.create_date ?? "")}</span>,
    },
  ];

  return (
    <div className="xl-page">
      <PageHead
        title="POC 库"
        sub="nuclei 模板库：导入自定义模板，启停参与扫描的范围，试跑验证；任务开启 POC 扫描后自动加载启用中的模板。"
        actions={
          canWrite && (
            <Button variant="primary" onClick={() => setImportOpen(true)}>
              <FlaskConical size={14} /> 导入模板
            </Button>
          )
        }
      />

      <div className="poc-strip">
        <div className="poc-strip__item">
          <StatusDot tone={engine.data?.available ? "jade" : "rose"}>
            {engine.data?.available ? `nuclei ${engine.data.version || "可用"}` : "nuclei 未安装"}
          </StatusDot>
        </div>
        <div className="poc-strip__item u-dim">模板 {stats.data?.total ?? "—"} 个</div>
        <div className="poc-strip__item u-dim">启用 {stats.data?.enabled ?? "—"} 个</div>
        {Object.entries(stats.data?.by_severity ?? {}).map(([key, count]) => (
          <div key={key} className="poc-strip__item">
            <StatusDot tone={SEVERITY_TONE[key] ?? "dim"}>
              {SEVERITY_LABEL[key] ?? key} {count}
            </StatusDot>
          </div>
        ))}
      </div>

      <Panel title="模板列表" extra={<span className="u-muted">{list.data?.total ?? 0} 个</span>}>
        <div className="filters">
          <Input
            value={keyword}
            placeholder="搜索 ID / 名称 / 标签 / CVE"
            onChange={(event) => setKeyword(event.target.value)}
          />
          <Select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">全部等级</option>
            {Object.keys(SEVERITY_LABEL).map((key) => (
              <option key={key} value={key}>{SEVERITY_LABEL[key]}</option>
            ))}
          </Select>
          <Select value={tag} onChange={(event) => setTag(event.target.value)}>
            <option value="">全部标签</option>
            {(stats.data?.top_tags ?? []).map((item) => (
              <option key={item.tag} value={item.tag}>{item.tag}（{item.count}）</option>
            ))}
          </Select>
          <Select value={enabledFilter} onChange={(event) => setEnabledFilter(event.target.value)}>
            <option value="">启用不限</option>
            <option value="true">仅启用</option>
            <option value="false">仅停用</option>
          </Select>
        </div>
        <Table<PocTemplate>
          columns={columns}
          rows={list.data?.items ?? []}
          rowKey={(row) => row._id}
          loading={list.isPending}
          error={list.error ? errorMessage(list.error, "模板列表加载失败") : null}
          onRetry={() => void list.refetch()}
          empty={
            <Empty>
              还没有模板。点右上角「导入模板」粘贴 nuclei 模板 YAML，或从服务器目录批量导入。
            </Empty>
          }
        />
      </Panel>

      <Panel title="最近命中" extra={<span className="u-muted">{hits.data?.total ?? 0} 条</span>}>
        <Table<PocHit>
          columns={hitColumns}
          rows={hits.data?.items ?? []}
          rowKey={(row) => row._id}
          loading={hits.isPending}
          error={hits.error ? errorMessage(hits.error, "命中列表加载失败") : null}
          onRetry={() => void hits.refetch()}
          empty={<Empty>还没有命中。任务策略开启「POC 扫描」后，命中会出现在这里。</Empty>}
        />
      </Panel>

      <ImportDrawer open={importOpen} onOpenChange={setImportOpen} onDone={refresh} />
      <TestDrawer template={testTemplate} onClose={() => setTestTemplate(null)} />
      <DetailDrawer detailId={detailId} onClose={() => setDetailId("")} />
    </div>
  );
}
