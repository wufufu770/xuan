/** 资产表：域名、站点、IP、证书、URL、文件泄漏、资产线索、C 段、服务。资产库和任务详情共用。 */
import * as React from "react";
import { Link } from "react-router-dom";
import { Download, Trash2, X } from "lucide-react";
import { Button, ConfirmDialog, LinkCell, Pager, Select, Switch, Table, Tag, useToast, type Column } from "../../ui";
import { useAuth } from "../../app/auth";
import { errorMessage, http, type Query } from "../../lib/api";
import { saveFromApi } from "../../lib/download";
import { fmtBytes, fmtDate, shortId } from "../../lib/format";
import { useAction, useInvalidate, useList } from "../../lib/query";
import type { ListState } from "../../lib/listState";
import type {
  CertItem,
  CipItem,
  ClueItem,
  DomainItem,
  FileleakItem,
  IpItem,
  NpocServiceItem,
  ServiceItem,
  SiteItem,
  UrlItem,
} from "../../lib/types";
import { RecordDrawer, type FieldSpec } from "./RecordDrawer";

interface TableProps {
  state: ListState;
  /** 固定筛选，例如任务详情里的 task_id */
  fixed?: Query;
}

/* ---------------------------------------------------------- 公用零件 */

function TaskLink({ taskId }: { taskId: unknown }) {
  if (typeof taskId !== "string" || !taskId) return <span className="u-dim">—</span>;
  return (
    <Link to={`/tasks/${taskId}`} className="xl-table__cell-link u-mono" title={taskId}>
      {shortId(taskId, 6)}
    </Link>
  );
}

function listText(items: string[] | undefined, max = 2): string {
  if (!items || items.length === 0) return "—";
  return items.length > max ? `${items.slice(0, max).join(", ")} +${items.length - max}` : items.join(", ");
}

/** 下拉选搜索字段 + 输入框的一体控件 */
function FieldSearch({ state, fields }: { state: ListState; fields: Array<{ key: string; label: string }> }) {
  const field = state.extra.sf ?? fields[0].key;
  const current = fields.find((item) => item.key === field) ?? fields[0];
  return (
    <div className="fs">
      <select
        className="fs__select"
        aria-label="搜索字段"
        value={field}
        onChange={(event) => state.setExtra({ sf: event.target.value === fields[0].key ? null : event.target.value })}
      >
        {fields.map((item) => (
          <option key={item.key} value={item.key}>
            {item.label}
          </option>
        ))}
      </select>
      <input
        className="fs__input"
        value={state.keywordInput}
        onChange={(event) => state.setKeywordInput(event.target.value)}
        placeholder={`按${current.label}搜索`}
        spellCheck={false}
      />
      {state.keywordInput && (
        <button type="button" className="fs__clear" onClick={() => state.setKeywordInput("")} aria-label="清空搜索">
          <X size={12} />
        </button>
      )}
    </div>
  );
}

function FilterSelect({
  value,
  onChange,
  label,
  options,
}: {
  value: string;
  onChange: (value: string) => void;
  label: string;
  options: Array<{ value: string; label: string }>;
}) {
  return (
    <Select className="w-sm" value={value} onChange={(event) => onChange(event.target.value)} aria-label={label}>
      <option value="">{label}</option>
      {options.map((item) => (
        <option key={item.value} value={item.value}>
          {item.label}
        </option>
      ))}
    </Select>
  );
}

/** 勾选 + 批量删除 */
function useBulkDelete<T extends { _id: string }>(path: string, rows: T[]) {
  const { canWrite } = useAuth();
  const invalidate = useInvalidate();
  const [picked, setPicked] = React.useState<Set<string>>(() => new Set());
  const [ask, setAsk] = React.useState(false);
  const ids = rows.filter((row) => picked.has(row._id)).map((row) => row._id);
  const remove = useAction(
    () => http.post(path, { _id: ids }),
    {
      success: () => `已删除 ${ids.length} 条记录`,
      error: "删除失败",
      onSuccess: () => {
        setPicked(new Set());
        setAsk(false);
        void invalidate();
      },
    },
  );
  const toggle = (key: string) =>
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  const selectAll = (checked: boolean) => setPicked(checked ? new Set(rows.map((row) => row._id)) : new Set());
  return { canWrite, picked, toggle, selectAll, ids, ask, setAsk, remove };
}

function BulkBar({ bulk }: { bulk: ReturnType<typeof useBulkDelete<never>> }) {
  if (bulk.ids.length === 0) return null;
  return (
    <>
      <span className="u-muted">已选 {bulk.ids.length} 项</span>
      <Button size="sm" variant="danger" onClick={() => bulk.setAsk(true)}>
        <Trash2 size={13} /> 删除
      </Button>
      <ConfirmDialog
        open={bulk.ask}
        onOpenChange={(open) => !open && bulk.setAsk(false)}
        title={`删除 ${bulk.ids.length} 条记录？`}
        confirmText="删除"
        danger
        loading={bulk.remove.loading}
        onConfirm={() => bulk.remove.run().catch(() => undefined)}
      >
        从数据库中移除这些记录，不可恢复。
      </ConfirmDialog>
    </>
  );
}

function useExportList() {
  const toast = useToast();
  return async (path: string, name: string, filter: Query) => {
    try {
      // 导出接口与列表共用分页，必须显式给大的 size 才是全量
      await saveFromApi(path, name, { ...filter, page: 1, size: 100000 });
    } catch (error) {
      toast(errorMessage(error, "导出失败"), "error");
    }
  };
}

function ExportButton({ onClick }: { onClick: () => void }) {
  return (
    <Button size="sm" onClick={onClick} title="导出当前筛选条件下的全部记录">
      <Download size={13} /> 导出
    </Button>
  );
}

function statusNode(status: number | undefined): React.ReactNode {
  if (status === undefined || status === null) return <span className="u-dim">—</span>;
  const tone = status >= 500 ? "var(--rose)" : status >= 400 ? "var(--amber)" : undefined;
  return <span className="u-num" style={tone ? { color: tone } : undefined}>{status}</span>;
}

function dateOnly(value: unknown): string {
  const text = value === null || value === undefined ? "" : String(value);
  return /^\d{4}-\d{2}-\d{2}/.test(text) ? text.slice(0, 10) : text;
}

/* ---------------------------------------------------------- 域名 */

const DOMAIN_FIELDS: FieldSpec[] = [
  { key: "domain", label: "域名", mono: true },
  { key: "fld", label: "主域名", mono: true },
  { key: "type", label: "解析类型" },
  { key: "record", label: "记录值", mono: true },
  { key: "ips", label: "解析 IP", mono: true },
  { key: "resolve_status", label: "解析状态", mono: true },
  { key: "cdn_name", label: "CDN" },
  { key: "waf_name", label: "WAF" },
  { key: "source", label: "首次来源" },
  { key: "sources", label: "全部来源" },
  { key: "task_id", label: "发现任务", render: (value) => <TaskLink taskId={value} /> },
  { key: "save_date", label: "首次发现" },
  { key: "update_date", label: "最近更新" },
];

export function DomainTable({ state, fixed }: TableProps) {
  const exportList = useExportList();
  const [detail, setDetail] = React.useState<DomainItem | null>(null);
  const field = state.extra.sf ?? "domain";
  const filter: Query = { ...fixed, ...(state.keyword ? { [field]: state.keyword } : {}), ...(state.extra.type ? { type: state.extra.type } : {}) };
  const list = useList<DomainItem>("/api/domain/", { page: state.page, size: state.size, filter });
  const bulk = useBulkDelete("/api/domain/delete/", list.items);

  const columns: Column<DomainItem>[] = [
    {
      key: "domain",
      title: "域名",
      mono: true,
      render: (row) => (
        <LinkCell onClick={() => setDetail(row)}>
          <span className="xl-cell-main">{row.domain}</span>
        </LinkCell>
      ),
    },
    { key: "type", title: "类型", render: (row) => (row.type ? row.type : <span className="u-dim">—</span>) },
    {
      key: "record",
      title: "记录值",
      mono: true,
      render: (row) => (
        <span className="xl-cell-main u-truncate" style={{ maxWidth: 240 }} title={row.record}>
          {row.record || <span className="u-dim">—</span>}
        </span>
      ),
    },
    {
      key: "ips",
      title: "IP",
      mono: true,
      render: (row) => (
        <span className="xl-cell-main u-truncate" style={{ maxWidth: 220 }} title={(row.ips ?? []).join(", ")}>
          {row.ips?.length ? listText(row.ips) : <span className="u-dim">—</span>}
        </span>
      ),
    },
    {
      key: "edge",
      title: "CDN / WAF",
      render: (row) =>
        row.cdn_name || row.waf_name ? [row.cdn_name, row.waf_name].filter(Boolean).join(" / ") : <span className="u-dim">—</span>,
    },
    { key: "source", title: "来源", render: (row) => <span className="u-muted">{row.source || "—"}</span> },
    { key: "task_id", title: "任务", render: (row) => <TaskLink taskId={row.task_id} /> },
    {
      key: "update_date",
      title: "更新时间",
      render: (row) => <span className="u-num u-muted">{fmtDate(row.update_date ?? row.save_date)}</span>,
    },
  ];

  return (
    <div className="xl-section">
      <div className="filters">
        <FieldSearch
          state={state}
          fields={[
            { key: "domain", label: "域名" },
            { key: "record", label: "记录值" },
            { key: "ips", label: "IP" },
          ]}
        />
        <FilterSelect
          label="解析类型"
          value={state.extra.type ?? ""}
          onChange={(value) => state.setExtra({ type: value || null })}
          options={[
            { value: "A", label: "A" },
            { value: "CNAME", label: "CNAME" },
            { value: "UNKNOWN", label: "未解析" },
          ]}
        />
        <span className="u-grow" />
        <BulkBar bulk={bulk} />
        <ExportButton onClick={() => void exportList("/api/domain/export/", "domains.txt", filter)} />
      </div>
      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        selected={bulk.canWrite ? bulk.picked : undefined}
        onToggleRow={bulk.toggle}
        onSelectAll={bulk.selectAll}
      />
      <Pager
        page={state.page}
        size={state.size}
        total={list.total}
        onPageChange={state.setPage}
        onSizeChange={state.persisted ? state.setSize : undefined}
      />
      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title={detail?.domain ?? ""}
        subtitle="域名"
        record={detail}
        fields={DOMAIN_FIELDS}
      />
    </div>
  );
}

/* ---------------------------------------------------------- 站点 */

function screenshotSrc(row: SiteItem): string | null {
  const path = row.screenshot;
  if (!path) return null;
  // 站点记录里存的是 /image/…，接口实际挂在 /api 下
  return path.startsWith("/image/") ? `/api${path}` : path;
}

const SITE_FIELDS: FieldSpec[] = [
  { key: "site", label: "站点", mono: true },
  { key: "hostname", label: "主机名", mono: true },
  { key: "title", label: "标题" },
  { key: "browser_title", label: "浏览器渲染标题" },
  { key: "status", label: "状态码" },
  { key: "ip", label: "IP", mono: true },
  { key: "http_server", label: "Web 服务", mono: true },
  { key: "finger", label: "指纹", render: (value) => (Array.isArray(value) ? value.map((item) => (item as { name?: string }).name).filter(Boolean).join("、") : "—") },
  { key: "favicon.hash", label: "Favicon Hash", mono: true },
  { key: "cdn_name", label: "CDN" },
  { key: "waf_name", label: "WAF" },
  { key: "spa_framework", label: "前端框架" },
  { key: "quality_state", label: "质量状态", mono: true },
  { key: "tag", label: "标签", render: (value) => (Array.isArray(value) ? value.join("、") : value ? String(value) : "—") },
  { key: "source", label: "首次来源" },
  { key: "sources", label: "全部来源" },
  { key: "task_id", label: "发现任务", render: (value) => <TaskLink taskId={value} /> },
  { key: "save_date", label: "首次发现" },
  { key: "update_date", label: "最近更新" },
];

export function SiteTable({ state, fixed }: TableProps) {
  const exportList = useExportList();
  const [detail, setDetail] = React.useState<SiteItem | null>(null);
  const field = state.extra.sf ?? "site";
  const noise = state.extra.noise === "1";
  const filter: Query = {
    ...fixed,
    ...(state.keyword ? { [field]: state.keyword } : {}),
    ...(state.extra.status ? { status: Number(state.extra.status) } : {}),
    ...(noise ? { include_noise: true } : {}),
  };
  const list = useList<SiteItem>("/api/site/", { page: state.page, size: state.size, filter });
  const bulk = useBulkDelete("/api/site/delete/", list.items);

  const columns: Column<SiteItem>[] = [
    {
      key: "site",
      title: "站点",
      mono: true,
      render: (row) => (
        <LinkCell onClick={() => setDetail(row)}>
          <span className="xl-cell-main" style={{ maxWidth: 300}} title={row.site}>
            {row.site}
          </span>
        </LinkCell>
      ),
    },
    {
      key: "title",
      title: "标题",
      render: (row) => (
        <span className="xl-cell-main u-truncate" style={{ maxWidth: 280 }} title={row.title}>
          {row.title || <span className="u-dim">—</span>}
        </span>
      ),
    },
    { key: "status", title: "状态码", align: "right", render: (row) => statusNode(row.status ?? row.status_code) },
    {
      key: "finger",
      title: "指纹",
      render: (row) => {
        const names = (row.finger ?? []).map((item) => item.name).filter(Boolean);
        if (names.length === 0) return <span className="u-dim">—</span>;
        return (
          <span className="xl-tags">
            {names.slice(0, 3).map((name) => (
              <Tag key={name}>{name}</Tag>
            ))}
            {names.length > 3 && <Tag>+{names.length - 3}</Tag>}
          </span>
        );
      },
    },
    { key: "ip", title: "IP", mono: true, render: (row) => row.ip || <span className="u-dim">—</span> },
    { key: "server", title: "Web 服务", render: (row) => <span className="u-muted">{row.http_server ?? row.webserver ?? "—"}</span> },
    {
      key: "edge",
      title: "CDN / WAF",
      render: (row) => (row.cdn_name || row.waf_name ? [row.cdn_name, row.waf_name].filter(Boolean).join(" / ") : <span className="u-dim">—</span>),
    },
    { key: "task_id", title: "任务", render: (row) => <TaskLink taskId={row.task_id} /> },
  ];

  const shot = detail ? screenshotSrc(detail) : null;

  return (
    <div className="xl-section">
      <div className="filters">
        <FieldSearch
          state={state}
          fields={[
            { key: "site", label: "站点" },
            { key: "title", label: "标题" },
            { key: "ip", label: "IP" },
            { key: "finger.name", label: "指纹" },
          ]}
        />
        <FilterSelect
          label="状态码"
          value={state.extra.status ?? ""}
          onChange={(value) => state.setExtra({ status: value || null })}
          options={["200", "301", "302", "401", "403", "404", "500"].map((value) => ({ value, label: value }))}
        />
        <label className="xl-check-row" style={{ gap: 8 }}>
          <Switch checked={noise} onCheckedChange={(checked) => state.setExtra({ noise: checked ? "1" : null })} />
          含噪声站点
        </label>
        <span className="u-grow" />
        <BulkBar bulk={bulk} />
        <ExportButton onClick={() => void exportList("/api/site/export/", "sites.txt", filter)} />
      </div>
      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        selected={bulk.canWrite ? bulk.picked : undefined}
        onToggleRow={bulk.toggle}
        onSelectAll={bulk.selectAll}
      />
      <Pager
        page={state.page}
        size={state.size}
        total={list.total}
        onPageChange={state.setPage}
        onSizeChange={state.persisted ? state.setSize : undefined}
      />
      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title={detail?.site ?? ""}
        subtitle="站点"
        record={detail}
        fields={SITE_FIELDS}
        size="lg"
      >
        {shot && <img className="rec-shot" src={shot} alt="站点截图" loading="lazy" />}
      </RecordDrawer>
    </div>
  );
}

/* ---------------------------------------------------------- IP */

const IP_FIELDS: FieldSpec[] = [
  { key: "ip", label: "IP", mono: true },
  { key: "ip_type", label: "类型" },
  {
    key: "port_info",
    label: "开放端口",
    render: (value) => (
      <span className="u-mono" style={{ whiteSpace: "pre-wrap" }}>
        {Array.isArray(value)
          ? value
              .map((item) => {
                const port = item as { port_id?: number; service_name?: string; product?: string; version?: string };
                return [port.port_id, port.service_name, port.product, port.version].filter(Boolean).join(" / ");
              })
              .join("\n")
          : "—"}
      </span>
    ),
  },
  { key: "domain", label: "解析到该 IP 的域名", mono: true },
  { key: "os_info.name", label: "操作系统" },
  { key: "cdn_name", label: "CDN" },
  { key: "geo_asn.organization", label: "ASN 组织" },
  { key: "geo_asn.number", label: "AS 编号" },
  { key: "geo_city.country_name", label: "国家" },
  { key: "geo_city.region_name", label: "地区" },
  { key: "geo_city.city", label: "城市" },
  { key: "task_id", label: "发现任务", render: (value) => <TaskLink taskId={value} /> },
  { key: "save_date", label: "首次发现" },
  { key: "update_date", label: "最近更新" },
];

export function IpTable({ state, fixed }: TableProps) {
  const exportList = useExportList();
  const [detail, setDetail] = React.useState<IpItem | null>(null);
  const field = state.extra.sf ?? "ip";
  const filter: Query = { ...fixed, ...(state.keyword ? { [field]: state.keyword } : {}), ...(state.extra.ip_type ? { ip_type: state.extra.ip_type } : {}) };
  const list = useList<IpItem>("/api/ip/", { page: state.page, size: state.size, filter });
  const bulk = useBulkDelete("/api/ip/delete/", list.items);

  const columns: Column<IpItem>[] = [
    {
      key: "ip",
      title: "IP",
      mono: true,
      render: (row) => (
        <LinkCell onClick={() => setDetail(row)}>
          <span className="xl-cell-main">{row.ip}</span>
        </LinkCell>
      ),
    },
    { key: "ip_type", title: "类型", render: (row) => row.ip_type || <span className="u-dim">—</span> },
    {
      key: "ports",
      title: "开放端口",
      render: (row) => {
        const ports = [...(row.port_info ?? [])].sort((a, b) => a.port_id - b.port_id);
        if (ports.length === 0) return <span className="u-dim">—</span>;
        return (
          <span className="xl-cell-main u-truncate" style={{ maxWidth: 260 }} title={ports.map((item) => [item.port_id, item.service_name].filter(Boolean).join(" ")).join("\n")}>
            <span className="u-num">{ports.slice(0, 8).map((item) => item.port_id).join(", ")}</span>
            {ports.length > 8 && <span className="u-muted"> +{ports.length - 8}</span>}
          </span>
        );
      },
    },
    { key: "domain", title: "域名", align: "right", render: (row) => <span className="u-num u-muted">{row.domain?.length ?? "—"}</span> },
    { key: "os", title: "操作系统", render: (row) => <span className="u-muted u-truncate xl-cell-main" style={{ maxWidth: 160 }} title={row.os_info?.name}>{row.os_info?.name ?? "—"}</span> },
    { key: "cdn", title: "CDN", render: (row) => row.cdn_name || <span className="u-dim">—</span> },
    {
      key: "geo",
      title: "归属",
      render: (row) => (
        <span className="u-muted u-truncate xl-cell-main" style={{ maxWidth: 200 }} title={[row.geo_city?.region_name, row.geo_asn?.organization].filter(Boolean).join(" · ")}>
          {[row.geo_city?.region_name, row.geo_asn?.organization].filter(Boolean).join(" · ") || <span className="u-dim">—</span>}
        </span>
      ),
    },
    { key: "task_id", title: "任务", render: (row) => <TaskLink taskId={row.task_id} /> },
  ];

  return (
    <div className="xl-section">
      <div className="filters">
        <FieldSearch
          state={state}
          fields={[
            { key: "ip", label: "IP" },
            { key: "domain", label: "域名" },
            { key: "port_info.service_name", label: "服务" },
            { key: "os_info.name", label: "操作系统" },
          ]}
        />
        <FilterSelect
          label="IP 类型"
          value={state.extra.ip_type ?? ""}
          onChange={(value) => state.setExtra({ ip_type: value || null })}
          options={[
            { value: "PUBLIC", label: "公网" },
            { value: "PRIVATE", label: "内网" },
          ]}
        />
        <span className="u-grow" />
        <BulkBar bulk={bulk} />
        <ExportButton onClick={() => void exportList("/api/ip/export_ip/", "ips.txt", filter)} />
      </div>
      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        selected={bulk.canWrite ? bulk.picked : undefined}
        onToggleRow={bulk.toggle}
        onSelectAll={bulk.selectAll}
      />
      <Pager page={state.page} size={state.size} total={list.total} onPageChange={state.setPage} onSizeChange={state.persisted ? state.setSize : undefined} />
      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title={detail?.ip ?? ""}
        subtitle="IP"
        record={detail}
        fields={IP_FIELDS}
      />
    </div>
  );
}

/* ---------------------------------------------------------- 证书 */

const CERT_FIELDS: FieldSpec[] = [
  { key: "ip", label: "IP", mono: true },
  { key: "port", label: "端口" },
  { key: "target", label: "验证目标", mono: true },
  { key: "cert.subject_dn", label: "主体", mono: true },
  { key: "cert.issuer_dn", label: "签发者", mono: true },
  { key: "cert.signature_algorithm", label: "签名算法" },
  { key: "cert.serial_number", label: "序列号", mono: true },
  { key: "cert.validity.start", label: "生效时间" },
  { key: "cert.validity.end", label: "到期时间" },
  { key: "cert.fingerprint.sha256", label: "SHA-256", mono: true },
  { key: "cert.fingerprint.sha1", label: "SHA-1", mono: true },
  { key: "cert.extensions.subjectAltName", label: "备用域名（SAN）", mono: true },
  { key: "source", label: "来源" },
  { key: "relation_level", label: "关联强度" },
  { key: "task_id", label: "发现任务", render: (value) => <TaskLink taskId={value} /> },
  { key: "save_date", label: "发现时间" },
];

export function CertTable({ state, fixed }: TableProps) {
  const [detail, setDetail] = React.useState<CertItem | null>(null);
  const field = state.extra.sf ?? "ip";
  const filter: Query = { ...fixed, ...(state.keyword ? { [field]: state.keyword } : {}) };
  const list = useList<CertItem>("/api/cert/", { page: state.page, size: state.size, filter });
  const bulk = useBulkDelete("/api/cert/delete/", list.items);

  const columns: Column<CertItem>[] = [
    {
      key: "ip",
      title: "IP : 端口",
      mono: true,
      render: (row) => (
        <LinkCell onClick={() => setDetail(row)}>
          <span className="xl-cell-main">
            {row.ip}
            {row.port ? `:${row.port}` : ""}
          </span>
        </LinkCell>
      ),
    },
    {
      key: "subject",
      title: "证书主体",
      render: (row) => (
        <span className="xl-cell-main u-truncate" style={{ maxWidth: 240 }} title={row.cert?.subject_dn}>
          {row.cert?.subject_dn || <span className="u-dim">—</span>}
        </span>
      ),
    },
    {
      key: "issuer",
      title: "签发者",
      render: (row) => (
        <span className="xl-cell-main u-truncate u-muted" style={{ maxWidth: 200 }} title={row.cert?.issuer_dn}>
          {row.cert?.issuer_dn || <span className="u-dim">—</span>}
        </span>
      ),
    },
    {
      key: "validity",
      title: "有效期",
      render: (row) => {
        const validity = row.cert?.validity;
        if (!validity?.start && !validity?.end) return <span className="u-dim">—</span>;
        return (
          <span className="u-num u-muted">
            {dateOnly(validity?.start)} → {dateOnly(validity?.end)}
          </span>
        );
      },
    },
    {
      key: "expired",
      title: "状态",
      render: (row) =>
        row.cert?.validity?.expired ? <span style={{ color: "var(--rose)" }}>已过期</span> : <span className="u-dim">—</span>,
    },
    {
      key: "san",
      title: "域名数",
      align: "right",
      render: (row) => {
        const san = row.cert?.extensions?.subjectAltName;
        const count = san ? (san.match(/DNS:/gi) ?? []).length : 0;
        return <span className="u-num u-muted">{count || "—"}</span>;
      },
    },
    { key: "task_id", title: "任务", render: (row) => <TaskLink taskId={row.task_id} /> },
  ];

  return (
    <div className="xl-section">
      <div className="filters">
        <FieldSearch
          state={state}
          fields={[
            { key: "ip", label: "IP" },
            { key: "cert.subject_dn", label: "主体" },
            { key: "cert.issuer_dn", label: "签发者" },
            { key: "cert.extensions.subjectAltName", label: "备用域名" },
            { key: "cert.fingerprint.sha256", label: "SHA-256" },
          ]}
        />
        <span className="u-grow" />
        <BulkBar bulk={bulk} />
      </div>
      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        selected={bulk.canWrite ? bulk.picked : undefined}
        onToggleRow={bulk.toggle}
        onSelectAll={bulk.selectAll}
      />
      <Pager page={state.page} size={state.size} total={list.total} onPageChange={state.setPage} onSizeChange={state.persisted ? state.setSize : undefined} />
      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title={detail ? `${detail.ip}${detail.port ? `:${detail.port}` : ""}` : ""}
        subtitle="证书"
        record={detail}
        fields={CERT_FIELDS}
        size="lg"
      />
    </div>
  );
}

/* ---------------------------------------------------------- URL */

const URL_FIELDS: FieldSpec[] = [
  { key: "url", label: "URL", mono: true },
  { key: "site", label: "站点", mono: true },
  { key: "title", label: "标题" },
  { key: "status_code", label: "状态码" },
  { key: "content_length", label: "响应大小" },
  { key: "url_type", label: "类型", mono: true },
  { key: "source", label: "首次来源" },
  { key: "sources", label: "全部来源" },
  { key: "task_id", label: "发现任务", render: (value) => <TaskLink taskId={value} /> },
  { key: "save_date", label: "发现时间" },
];

export function UrlTable({ state, fixed }: TableProps) {
  const exportList = useExportList();
  const [detail, setDetail] = React.useState<UrlItem | null>(null);
  const field = state.extra.sf ?? "url";
  const filter: Query = { ...fixed, ...(state.keyword ? { [field]: state.keyword } : {}) };
  const list = useList<UrlItem>("/api/url/", { page: state.page, size: state.size, filter });

  const columns: Column<UrlItem>[] = [
    {
      key: "url",
      title: "URL",
      mono: true,
      render: (row) => (
        <LinkCell onClick={() => setDetail(row)}>
          <span className="xl-cell-main u-truncate" style={{ maxWidth: 420 }} title={row.url}>
            {row.url}
          </span>
        </LinkCell>
      ),
    },
    {
      key: "title",
      title: "标题",
      render: (row) => (
        <span className="xl-cell-main u-truncate" style={{ maxWidth: 240 }} title={row.title}>
          {row.title || <span className="u-dim">—</span>}
        </span>
      ),
    },
    { key: "status_code", title: "状态码", align: "right", render: (row) => statusNode(row.status_code) },
    { key: "content_length", title: "大小", align: "right", render: (row) => <span className="u-num u-muted">{fmtBytes(row.content_length)}</span> },
    { key: "url_type", title: "类型", render: (row) => row.url_type || <span className="u-dim">—</span> },
    { key: "task_id", title: "任务", render: (row) => <TaskLink taskId={row.task_id} /> },
  ];

  return (
    <div className="xl-section">
      <div className="filters">
        <FieldSearch
          state={state}
          fields={[
            { key: "url", label: "URL" },
            { key: "site", label: "站点" },
            { key: "title", label: "标题" },
          ]}
        />
        <span className="u-grow" />
        <ExportButton onClick={() => void exportList("/api/url/export/", "urls.txt", filter)} />
      </div>
      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
      />
      <Pager page={state.page} size={state.size} total={list.total} onPageChange={state.setPage} onSizeChange={state.persisted ? state.setSize : undefined} />
      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title="URL"
        subtitle="URL"
        record={detail}
        fields={URL_FIELDS}
        size="lg"
      />
    </div>
  );
}

/* ---------------------------------------------------------- 文件泄漏 */

const LEAK_FIELDS: FieldSpec[] = [
  { key: "url", label: "URL", mono: true },
  { key: "site", label: "站点", mono: true },
  { key: "title", label: "标题" },
  { key: "status_code", label: "状态码" },
  { key: "content_length", label: "响应大小" },
  { key: "scanner", label: "发现方式", mono: true },
  { key: "source", label: "首次来源" },
  { key: "sources", label: "全部来源" },
  { key: "redirect_url", label: "跳转地址", mono: true },
  { key: "redirect_type", label: "跳转类型" },
  { key: "final_url", label: "最终地址", mono: true },
  { key: "final_title", label: "最终页面标题" },
  { key: "frameworks", label: "框架", render: (value) => (Array.isArray(value) ? value.join("、") : value ? String(value) : "—") },
  { key: "task_id", label: "发现任务", render: (value) => <TaskLink taskId={value} /> },
  { key: "save_date", label: "发现时间" },
];

const SCANNER_LABEL: Record<string, string> = { ffuf: "目录扫描", wayback: "历史快照", bing: "搜索引擎", framework_probe: "框架探测" };

export function FileleakTable({ state, fixed }: TableProps) {
  const [detail, setDetail] = React.useState<FileleakItem | null>(null);
  const field = state.extra.sf ?? "url";
  const filter: Query = { ...fixed, ...(state.keyword ? { [field]: state.keyword } : {}) };
  const list = useList<FileleakItem>("/api/fileleak/", { page: state.page, size: state.size, filter });
  const bulk = useBulkDelete("/api/fileleak/delete/", list.items);

  const columns: Column<FileleakItem>[] = [
    {
      key: "url",
      title: "路径",
      mono: true,
      render: (row) => (
        <LinkCell onClick={() => setDetail(row)}>
          <span className="xl-cell-main u-truncate" style={{ maxWidth: 420 }} title={row.url}>
            {row.url}
          </span>
        </LinkCell>
      ),
    },
    {
      key: "title",
      title: "标题",
      render: (row) => (
        <span className="xl-cell-main u-truncate" style={{ maxWidth: 220 }} title={row.title}>
          {row.title || <span className="u-dim">—</span>}
        </span>
      ),
    },
    { key: "status_code", title: "状态码", align: "right", render: (row) => statusNode(row.status_code) },
    { key: "content_length", title: "大小", align: "right", render: (row) => <span className="u-num u-muted">{fmtBytes(row.content_length)}</span> },
    { key: "scanner", title: "发现方式", render: (row) => (row.scanner ? SCANNER_LABEL[row.scanner] ?? row.scanner : <span className="u-dim">—</span>) },
    {
      key: "redirect",
      title: "跳转到",
      render: (row) =>
        row.redirect_host ? (
          <span className="u-row" style={{ gap: 6 }}>
            {row.redirect_type === "sso" && <Tag>SSO</Tag>}
            <span className="xl-cell-main u-truncate u-muted" style={{ maxWidth: 200 }} title={row.redirect_host}>
              {row.redirect_host}
            </span>
          </span>
        ) : (
          <span className="u-dim">—</span>
        ),
    },
    { key: "task_id", title: "任务", render: (row) => <TaskLink taskId={row.task_id} /> },
  ];

  return (
    <div className="xl-section">
      <div className="filters">
        <FieldSearch
          state={state}
          fields={[
            { key: "url", label: "路径" },
            { key: "site", label: "站点" },
            { key: "title", label: "标题" },
            { key: "redirect_host", label: "跳转域名" },
          ]}
        />
        <span className="u-grow" />
        <BulkBar bulk={bulk} />
      </div>
      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        selected={bulk.canWrite ? bulk.picked : undefined}
        onToggleRow={bulk.toggle}
        onSelectAll={bulk.selectAll}
      />
      <Pager page={state.page} size={state.size} total={list.total} onPageChange={state.setPage} onSizeChange={state.persisted ? state.setSize : undefined} />
      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title="文件泄漏"
        subtitle="路径"
        record={detail}
        fields={LEAK_FIELDS}
        size="lg"
      />
    </div>
  );
}

/* ---------------------------------------------------------- 资产线索（WIH） */

const CLUE_FIELDS: FieldSpec[] = [
  { key: "content", label: "内容", mono: true },
  { key: "record_type", label: "规则", mono: true },
  { key: "site", label: "来源站点", mono: true },
  { key: "url_site", label: "所属站点", mono: true },
  { key: "evidence_type", label: "证据类型" },
  { key: "discovered_from", label: "发现位置" },
  { key: "source", label: "采集器", mono: true },
  { key: "collector", label: "来源工具" },
  { key: "task_id", label: "任务", render: (value) => <TaskLink taskId={value} /> },
  { key: "save_date", label: "发现时间" },
];

export function ClueTable({ state, fixed }: TableProps) {
  const exportList = useExportList();
  const [detail, setDetail] = React.useState<ClueItem | null>(null);
  const field = state.extra.sf ?? "content";
  const filter: Query = { ...fixed, ...(state.keyword ? { [field]: state.keyword } : {}) };
  const list = useList<ClueItem>("/api/wih/", { page: state.page, size: state.size, filter });
  const bulk = useBulkDelete("/api/wih/delete/", list.items);

  const columns: Column<ClueItem>[] = [
    {
      key: "content",
      title: "内容",
      mono: true,
      render: (row) => (
        <LinkCell onClick={() => setDetail(row)}>
          <span className="xl-cell-main u-truncate" style={{ maxWidth: 460 }} title={row.content}>
            {row.content}
          </span>
        </LinkCell>
      ),
    },
    { key: "record_type", title: "规则", render: (row) => (row.record_type ? <Tag>{row.record_type}</Tag> : <span className="u-dim">—</span>) },
    {
      key: "site",
      title: "来源站点",
      mono: true,
      render: (row) => (
        <span className="xl-cell-main u-truncate" style={{ maxWidth: 240 }} title={row.site}>
          {row.site || <span className="u-dim">—</span>}
        </span>
      ),
    },
    { key: "evidence_type", title: "证据", render: (row) => <span className="u-muted">{row.evidence_type ?? "—"}</span> },
    { key: "source", title: "采集器", render: (row) => <span className="u-muted">{row.source ?? "—"}</span> },
    { key: "task_id", title: "任务", render: (row) => <TaskLink taskId={row.task_id} /> },
  ];

  return (
    <div className="xl-section">
      <div className="filters">
        <FieldSearch
          state={state}
          fields={[
            { key: "content", label: "内容" },
            { key: "site", label: "来源站点" },
            { key: "url_site", label: "所属站点" },
          ]}
        />
        <span className="u-grow" />
        <BulkBar bulk={bulk} />
        <ExportButton onClick={() => void exportList("/api/wih/export/", "wih.txt", filter)} />
      </div>
      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        selected={bulk.canWrite ? bulk.picked : undefined}
        onToggleRow={bulk.toggle}
        onSelectAll={bulk.selectAll}
      />
      <Pager page={state.page} size={state.size} total={list.total} onPageChange={state.setPage} onSizeChange={state.persisted ? state.setSize : undefined} />
      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title="资产线索"
        subtitle="WEB Info Hunter"
        record={detail}
        fields={CLUE_FIELDS}
        size="lg"
      />
    </div>
  );
}

/* ------------------------------------------------------------- C 段统计 */

const CIP_FIELDS: FieldSpec[] = [
  { key: "cidr_ip", label: "C 段", mono: true },
  { key: "ip_count", label: "IP 个数" },
  { key: "domain_count", label: "域名个数" },
  { key: "task_id", label: "任务", render: (value) => <TaskLink taskId={value} /> },
  { key: "save_date", label: "首次发现" },
  { key: "update_date", label: "最近更新" },
];

export function CipTable({ state, fixed }: TableProps) {
  const [detail, setDetail] = React.useState<CipItem | null>(null);
  const field = state.extra.sf ?? "cidr_ip";
  const filter: Query = { ...fixed, ...(state.keyword ? { [field]: state.keyword } : {}) };
  const list = useList<CipItem>("/api/cip/", { page: state.page, size: state.size, filter });

  const columns: Column<CipItem>[] = [
    {
      key: "cidr_ip",
      title: "C 段",
      mono: true,
      render: (row) => (
        <LinkCell onClick={() => setDetail(row)}>
          <span className="xl-cell-main" title={row.cidr_ip}>
            {row.cidr_ip || <span className="u-dim">—</span>}
          </span>
        </LinkCell>
      ),
    },
    { key: "ip_count", title: "IP 个数", align: "right", render: (row) => row.ip_count ?? <span className="u-dim">—</span> },
    { key: "domain_count", title: "域名个数", align: "right", render: (row) => row.domain_count ?? <span className="u-dim">—</span> },
    { key: "task_id", title: "任务", render: (row) => <TaskLink taskId={row.task_id} /> },
  ];

  return (
    <div className="xl-section">
      <div className="filters">
        <FieldSearch state={state} fields={[{ key: "cidr_ip", label: "C 段" }]} />
        <span className="u-grow" />
      </div>
      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
      />
      <Pager page={state.page} size={state.size} total={list.total} onPageChange={state.setPage} onSizeChange={state.persisted ? state.setSize : undefined} />
      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title={detail?.cidr_ip ?? ""}
        subtitle="C 段统计"
        record={detail}
        fields={CIP_FIELDS}
        size="lg"
      />
    </div>
  );
}

/* ------------------------------------------------------------- 系统服务 */

const SERVICE_FIELDS: FieldSpec[] = [
  { key: "service_name", label: "服务" },
  { key: "service_info.ip", label: "IP", mono: true },
  { key: "service_info.port_id", label: "端口" },
  { key: "service_info.product", label: "产品" },
  { key: "service_info.version", label: "版本" },
  { key: "task_id", label: "任务", render: (value) => <TaskLink taskId={value} /> },
  { key: "save_date", label: "首次发现" },
  { key: "update_date", label: "最近更新" },
];

export function ServiceTable({ state, fixed }: TableProps) {
  const [detail, setDetail] = React.useState<ServiceItem | null>(null);
  const field = state.extra.sf ?? "service_info.ip";
  const filter: Query = { ...fixed, ...(state.keyword ? { [field]: state.keyword } : {}) };
  const list = useList<ServiceItem>("/api/service/", { page: state.page, size: state.size, filter });

  const columns: Column<ServiceItem>[] = [
    {
      key: "service_info.ip",
      title: "IP:端口",
      mono: true,
      render: (row) => {
        const info = row.service_info ?? {};
        const text = info.ip ? `${info.ip}:${info.port_id ?? "?"}` : "—";
        return (
          <LinkCell onClick={() => setDetail(row)}>
            <span className="xl-cell-main" title={text}>
              {text}
            </span>
          </LinkCell>
        );
      },
    },
    { key: "service_name", title: "服务", render: (row) => (row.service_name ? <Tag>{row.service_name}</Tag> : <span className="u-dim">—</span>) },
    { key: "service_info.product", title: "产品", render: (row) => <span className="u-muted">{row.service_info?.product || "—"}</span> },
    { key: "service_info.version", title: "版本", render: (row) => <span className="u-muted">{row.service_info?.version || "—"}</span> },
    { key: "task_id", title: "任务", render: (row) => <TaskLink taskId={row.task_id} /> },
  ];

  return (
    <div className="xl-section">
      <div className="filters">
        <FieldSearch
          state={state}
          fields={[
            { key: "service_info.ip", label: "IP" },
            { key: "service_name", label: "服务" },
            { key: "service_info.product", label: "产品" },
          ]}
        />
        <span className="u-grow" />
      </div>
      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
      />
      <Pager page={state.page} size={state.size} total={list.total} onPageChange={state.setPage} onSizeChange={state.persisted ? state.setSize : undefined} />
      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title={detail?.service_info ? `${detail.service_info.ip ?? ""}:${detail.service_info.port_id ?? ""}` : ""}
        subtitle="系统服务"
        record={detail}
        fields={SERVICE_FIELDS}
        size="lg"
      />
    </div>
  );
}

/* ---------------------------------------------------- 服务协议识别（nPoC） */

const NPOC_FIELDS: FieldSpec[] = [
  { key: "scheme", label: "协议" },
  { key: "host", label: "主机", mono: true },
  { key: "port", label: "端口" },
  { key: "target", label: "目标", mono: true },
  { key: "task_id", label: "任务", render: (value) => <TaskLink taskId={value} /> },
  { key: "save_date", label: "首次发现" },
  { key: "update_date", label: "最近更新" },
];

export function NpocTable({ state, fixed }: TableProps) {
  const [detail, setDetail] = React.useState<NpocServiceItem | null>(null);
  const field = state.extra.sf ?? "host";
  const filter: Query = { ...fixed, ...(state.keyword ? { [field]: state.keyword } : {}) };
  const list = useList<NpocServiceItem>("/api/npoc_service/", { page: state.page, size: state.size, filter });

  const columns: Column<NpocServiceItem>[] = [
    {
      key: "host",
      title: "主机:端口",
      mono: true,
      render: (row) => {
        const text = row.host ? `${row.host}:${row.port ?? "?"}` : row.target || "—";
        return (
          <LinkCell onClick={() => setDetail(row)}>
            <span className="xl-cell-main u-truncate" style={{ maxWidth: 320 }} title={text}>
              {text}
            </span>
          </LinkCell>
        );
      },
    },
    { key: "scheme", title: "协议", render: (row) => (row.scheme ? <Tag>{row.scheme}</Tag> : <span className="u-dim">—</span>) },
    { key: "target", title: "目标", mono: true, render: (row) => <span className="u-muted">{row.target || "—"}</span> },
    { key: "task_id", title: "任务", render: (row) => <TaskLink taskId={row.task_id} /> },
  ];

  return (
    <div className="xl-section">
      <div className="filters">
        <FieldSearch
          state={state}
          fields={[
            { key: "host", label: "主机" },
            { key: "scheme", label: "协议" },
            { key: "target", label: "目标" },
          ]}
        />
        <span className="u-grow" />
      </div>
      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
      />
      <Pager page={state.page} size={state.size} total={list.total} onPageChange={state.setPage} onSizeChange={state.persisted ? state.setSize : undefined} />
      <RecordDrawer
        open={detail !== null}
        onOpenChange={(open) => !open && setDetail(null)}
        title={detail?.host ? `${detail.host}:${detail.port ?? ""}` : "服务协议识别"}
        subtitle="服务协议识别"
        record={detail}
        fields={NPOC_FIELDS}
        size="lg"
      />
    </div>
  );
}
