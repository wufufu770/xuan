/** 报告中心：按资产组生成 xlsx 资产报告（可选 LLM 执行摘要），异步任务轮询进度，历史可下载。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { Download, FileText, RefreshCw } from "lucide-react";

import {
  Button,
  Empty,
  Field,
  PageHead,
  Panel,
  Select,
  SwitchRow,
  Table,
  Tag,
  type Column,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { errorMessage, http } from "../lib/api";
import { useAction, useList } from "../lib/query";
import { saveFromApi } from "../lib/download";
import { fmtBytes, fmtDate } from "../lib/format";
import type { ReportItem, ReportJob, ScopeItem } from "../lib/types";

const STEP_LABEL: Record<string, string> = {
  waiting: "排队中",
  collect: "汇总资产数据",
  xlsx: "生成表格",
  llm_summary: "撰写 LLM 执行摘要",
  done: "完成",
  error: "失败",
};

export default function Reports() {
  useShellTitle("报告中心");
  const { canWrite } = useAuth();

  const scopes = useList<ScopeItem>("/api/asset_scope/", { page: 1, size: 100, filter: {} });
  const history = useQuery({
    queryKey: ["report-list"],
    queryFn: ({ signal }) => http.get<{ items: ReportItem[] }>("/api/report/list/", {}, signal),
    refetchOnWindowFocus: false,
  });

  const [scopeId, setScopeId] = React.useState("");
  const [useLlm, setUseLlm] = React.useState(false);
  const [job, setJob] = React.useState<ReportJob | null>(null);
  const timerRef = React.useRef<number | null>(null);

  React.useEffect(() => () => {
    if (timerRef.current) window.clearInterval(timerRef.current);
  }, []);

  const generate = useAction(async () => {
    const scope = scopes.items.find((item) => item._id === scopeId);
    const result = await http.post<{ job_id: string }>("/api/report/generate/", {
      scope_id: scopeId,
      scope_name: scope?.name ?? "",
      use_llm: useLlm,
    });
    return result;
  }, {
    success: "报告任务已投递",
    error: "投递失败",
    onSuccess: (result) => {
      const jobId = result.job_id;
      setJob({ status: "waiting", progress_done: 0, current: "waiting" });
      if (timerRef.current) window.clearInterval(timerRef.current);
      timerRef.current = window.setInterval(() => void poll(jobId), 1200);
    },
  });

  async function poll(jobId: string) {
    try {
      const result = await http.get<{ job: ReportJob }>("/api/report/job/", { job_id: jobId });
      setJob(result.job);
      if (result.job.status === "done" || result.job.status === "error") {
        if (timerRef.current) window.clearInterval(timerRef.current);
        timerRef.current = null;
        if (result.job.status === "done") {
          void history.refetch();
          setScopeId("");
        }
      }
    } catch {
      /* 单次轮询失败下次再试 */
    }
  }

  const columns: Column<ReportItem>[] = [
    {
      key: "filename",
      title: "文件",
      mono: true,
      render: (row) => (
        <span className="xl-cell-main">
          <FileText size={13} style={{ marginRight: 6, verticalAlign: -2 }} />
          {row.filename}
        </span>
      ),
    },
    { key: "scope_name", title: "资产组" },
    {
      key: "size",
      title: "大小",
      align: "right",
      render: (row) => <span className="u-num">{fmtBytes(row.size)}</span>,
    },
    {
      key: "llm_used",
      title: "摘要",
      render: (row) =>
        row.llm_used ? <Tag>LLM 执行摘要</Tag> : <span className="u-dim">—</span>,
    },
    {
      key: "summary",
      title: "内容",
      render: (row) => {
        const chips = Object.entries(row.counts ?? {})
          .filter(([, value]) => value > 0)
          .slice(0, 6)
          .map(([key, value]) => `${key} ${value}`)
          .join(" · ");
        return <span className="u-dim u-truncate" title={chips}>{chips || "—"}</span>;
      },
    },
    {
      key: "create_date",
      title: "生成时间",
      mono: true,
      render: (row) => <span className="u-dim">{fmtDate(row.create_date)}</span>,
    },
    {
      key: "actions",
      title: "",
      align: "right",
      render: (row) => (
        <Button
          size="sm"
          onClick={() => void saveFromApi("/api/report/download/", row.filename, { report_id: row._id })}
        >
          <Download size={13} /> 下载
        </Button>
      ),
    },
  ];

  const progress = job?.progress_done ?? 0;
  const busy = generate.loading || job?.status === "waiting" || job?.status === "running";

  return (
    <div className="xl-page">
      <PageHead
        title="报告中心"
        sub="按资产组汇总站点、域名、IP 与任务执行情况，生成 xlsx 报告；勾选后由 AI 撰写执行摘要。"
        actions={
          <Button icon aria-label="刷新" onClick={() => void history.refetch()}>
            <RefreshCw size={14} />
          </Button>
        }
      />

      <Panel title="生成报告">
        <div className="pw-form">
          <div className="u-row" style={{ gap: 12, alignItems: "flex-end", flexWrap: "wrap" }}>
            <Field label="资产组" required className="u-grow report-scope-field">
              <Select value={scopeId} onChange={(event) => setScopeId(event.target.value)}>
                <option value="">选择要出报告的资产组…</option>
                {scopes.items.map((scope) => (
                  <option key={scope._id} value={scope._id}>
                    {scope.name}（{scope.scope_type === "ip" ? "IP" : "域名"}）
                  </option>
                ))}
              </Select>
            </Field>
            {canWrite && (
              <Button variant="primary" loading={busy} disabled={!scopeId} onClick={() => generate.run()}>
                生成报告
              </Button>
            )}
          </div>
          {canWrite && (
            <SwitchRow
              label="AI 执行摘要"
              hint="报告生成后由大模型补一页执行摘要（需要已在数据源页配置 AI 供应商）"
              checked={useLlm}
              onCheckedChange={setUseLlm}
            />
          )}
          {job && (
            <div className="report-progress">
              <div className="bar__track">
                <div
                  className="bar__fill"
                  style={{ width: `${Math.max(4, progress)}%` }}
                />
              </div>
              <span className="u-dim">
                {STEP_LABEL[job.current ?? ""] ?? job.current} · {progress}%
                {job.status === "error" && `：${job.error ?? ""}`}
              </span>
            </div>
          )}
        </div>
      </Panel>

      <Panel title="历史报告" extra={<span className="u-muted">{history.data?.items.length ?? 0} 份</span>}>
        <Table<ReportItem>
          columns={columns}
          rows={history.data?.items ?? []}
          rowKey={(row) => row._id}
          loading={history.isPending}
          error={history.error ? errorMessage(history.error, "报告列表加载失败") : null}
          onRetry={() => void history.refetch()}
          empty={<Empty>还没有报告。选择一个资产组生成第一份。</Empty>}
        />
      </Panel>
    </div>
  );
}
