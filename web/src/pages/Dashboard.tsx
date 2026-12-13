/** 仪表盘：资产总量、最近任务、运行状态。只呈现真实数据，不做装饰性的图表。 */
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { Plus } from "lucide-react";
import { Button, Empty, ErrorState, KeyValue, Panel, PageHead, StatusDot, Table, type Column } from "../ui";
import { useShellTitle } from "../app/Shell";
import { useSummary } from "../app/LiveTasks";
import { useList } from "../lib/query";
import { taskStatusView } from "../lib/task";
import { errorMessage } from "../lib/api";
import type { SummaryHealth, TaskItem } from "../lib/types";
import { fmtDate, fmtNum } from "../lib/format";

function Stat({ label, value, foot, accent = false, to }: { label: string; value: number; foot?: ReactNode; accent?: boolean; to: string }) {
  return (
    <Link className="stat stat--link" to={to}>
      <span className="stat__label">{label}</span>
      <span className={`stat__value${accent ? " stat__value--accent" : ""}`}>{fmtNum(value)}</span>
      <span className="stat__foot">{foot}</span>
    </Link>
  );
}

function ratioText(ratio: number | null | undefined): string {
  if (ratio === null || ratio === undefined) return "—";
  const percent = ratio <= 1 ? ratio * 100 : ratio;
  return `${percent.toFixed(1)}%`;
}

function tokenText(apiTokens: number | null | undefined) {
  if (apiTokens === null || apiTokens === undefined) return "状态未知";
  return apiTokens > 0 ? "已启用" : "未启用";
}

function fengniaoText(feng: SummaryHealth["fengniao_token"]): string {
  if (!feng?.configured) return "未配置";
  const hours = feng.expires_in_hours;
  if (hours === null || hours === undefined) return "长期有效";
  if (hours <= 0) return "已过期";
  return hours >= 48 ? `${Math.round(hours / 24)} 天后过期` : `${hours.toFixed(1)} 小时后过期`;
}

export default function Dashboard() {
  useShellTitle("仪表盘");
  const summary = useSummary(30_000);
  const recent = useList<TaskItem>("/api/task/", { page: 1, size: 8, order: "-start_time", filter: {} });

  const data = summary.data;
  const health = data?.health;

  const composition = data
    ? [
        { label: "URL", value: data.urls },
        { label: "站点", value: data.sites },
        { label: "域名", value: data.domains },
        { label: "资产线索", value: data.wih_total },
        { label: "IP", value: data.ips },
        { label: "证书", value: data.certs },
      ].sort((a, b) => b.value - a.value)
    : [];
  const max = Math.max(1, ...composition.map((item) => item.value));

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
    {
      key: "count",
      title: "站点 / 域名 / IP",
      align: "right",
      render: (row) => (
        <span className="u-num u-muted">
          {fmtNum(row.statistic?.site_cnt ?? 0)} / {fmtNum(row.statistic?.domain_cnt ?? 0)} / {fmtNum(row.statistic?.ip_cnt ?? 0)}
        </span>
      ),
    },
    {
      key: "start_time",
      title: "开始时间",
      render: (row) => <span className="u-num u-muted">{fmtDate(row.start_time)}</span>,
    },
  ];

  return (
    <div className="xl-page">
      <PageHead
        title="仪表盘"
        sub={
          data ? (
            <>
              {data.running_tasks > 0 ? (
                <>
                  <b className="u-num">{fmtNum(data.running_tasks)}</b> 个任务运行中
                </>
              ) : (
                "当前没有运行中的任务"
              )}
            </>
          ) : undefined
        }
      />

      {summary.error ? (
        <ErrorState message={errorMessage(summary.error, "统计加载失败")} onRetry={() => void summary.refetch()} />
      ) : (
        <div className="stat-grid">
          {data ? (
            <>
              <Stat label="域名" value={data.domains} to="/assets/domain" foot={`已解析 ${fmtNum(data.resolved_domains)}`} />
              <Stat label="站点" value={data.sites} to="/assets/site" foot={`已研判 ${fmtNum(data.judged_sites)}`} />
              <Stat label="IP" value={data.ips} to="/assets/ip" />
              <Stat label="证书" value={data.certs} to="/assets/cert" />
              <Stat label="敏感接口" value={data.sensitive_findings} to="/assets/sensitive" accent />
              <Stat
                label="资产线索"
                value={data.wih_total}
                to="/assets/clue"
                foot={`域名线索 ${fmtNum(data.wih_domain_clues)} · URL 线索 ${fmtNum(data.wih_url_clues)}`}
              />
              <Stat label="指纹规则" value={data.fingerprints} to="/fingerprints" />
              <Stat label="任务" value={data.tasks} to="/tasks" foot={`${fmtNum(data.running_tasks)} 个运行中`} />
            </>
          ) : (
            Array.from({ length: 8 }, (_, index) => (
              <div className="stat" key={index}>
                <span className="xl-skeleton" style={{ width: "38%", height: 12 }} />
                <span className="xl-skeleton" style={{ width: "62%", height: 22, marginTop: 4 }} />
                <span className="xl-skeleton" style={{ width: "50%", height: 12 }} />
              </div>
            ))
          )}
        </div>
      )}

      <div className="grid grid--21">
        <Panel
          title="最近任务"
          extra={
            <Link to="/tasks" className="panel-more">
              全部任务
            </Link>
          }
        >
          <Table
            bare
            columns={columns}
            rows={recent.items}
            rowKey={(row) => row._id}
            loading={recent.isLoading}
            error={recent.error}
            onRetry={() => void recent.refetch()}
            empty={
              <Empty
                action={
                  <Link to="/tasks?new=1">
                    <Button size="sm">
                      <Plus size={13} /> 新建任务
                    </Button>
                  </Link>
                }
              >
                还没有任务
              </Empty>
            }
          />
        </Panel>

        <div className="grid">
          <Panel title="运行状态">
            <KeyValue
              items={[
                ["运行中任务", <span className="u-num">{data ? fmtNum(data.running_tasks) : "—"}</span>],
                [
                  "最近任务成功率",
                  <span className="u-num">
                    {ratioText(health?.tasks_recent?.success_rate)}
                    {health?.tasks_recent?.sample ? (
                      <span className="u-dim" style={{ marginLeft: 8 }}>
                        近 {health.tasks_recent.sample} 个
                      </span>
                    ) : null}
                  </span>,
                ],
                ["API 访问令牌", tokenText(health?.api_token_active)],
                ["风鸟令牌", fengniaoText(health?.fengniao_token)],
                ["指纹规则", <span className="u-num">{data ? fmtNum(data.fingerprints) : "—"}</span>],
                ["已研判站点", <span className="u-num">{data ? fmtNum(data.judged_sites) : "—"}</span>],
              ]}
            />
          </Panel>

          <Panel title="资产构成">
            <div className="bars">
              {composition.map((item) => (
                <div className="bar" key={item.label}>
                  <span className="bar__label">{item.label}</span>
                  <div className="bar__track">
                    <div className={`bar__fill${item.label === "资产线索" ? " bar__fill--accent" : ""}`} style={{ width: `${(item.value / max) * 100}%` }} />
                  </div>
                  <span className="bar__value">{fmtNum(item.value)}</span>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
