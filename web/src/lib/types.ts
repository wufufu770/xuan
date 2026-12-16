/**
 * 后端数据形状。字段名与后端文档逐字对应（下划线风格），不做改名，
 * 这样接口返回什么就能直接放进类型里，排查问题时也方便和 MongoDB 文档对照。
 */

/* ------------------------------------------------------------------ 通用 */

export interface Page<T> {
  items: T[];
  total: number;
  page?: number;
  size?: number;
}

/* ------------------------------------------------------------------ 仪表盘 */

export interface SummaryHealth {
  tasks_recent?: { sample: number; done: number; error: number; success_rate: number | null };
  api_token_active?: number;
  fengniao_token?: { configured: boolean; expires_ts?: number; expires_in_hours?: number | null };
  vuln_by_severity?: unknown;
}

export interface Summary {
  domains: number;
  resolved_domains: number;
  ips: number;
  sites: number;
  urls: number;
  certs: number;
  wih: number;
  wih_total: number;
  wih_domain_clues: number;
  wih_all_urls: number;
  wih_url_clues: number;
  sensitive_findings: number;
  cips: number;
  services: number;
  npoc_services: number;
  vulns: number;
  tasks: number;
  running_tasks: number;
  fingerprints: number;
  judged_sites: number;
  health?: SummaryHealth;
}

/* ------------------------------------------------------------------ 任务 */

export interface TaskStatistic {
  site_cnt?: number;
  domain_cnt?: number;
  ip_cnt?: number;
  cert_cnt?: number;
  service_cnt?: number;
  fileleak_cnt?: number;
  url_cnt?: number;
  vuln_cnt?: number;
  wih_cnt?: number;
  entry_cnt?: number;
  wih_finding_cnt?: number;
  wih_sensitive_cnt?: number;
  npoc_service_cnt?: number;
}

export interface TaskItem {
  _id: string;
  name: string;
  target: string;
  start_time: string;
  end_time: string;
  /** waiting / done / stop / error，或当前正在执行的阶段名 */
  status: string;
  type?: string;
  task_tag?: string;
  service?: Array<{ name: string; elapsed?: number }>;
  options?: Record<string, unknown>;
  statistic?: TaskStatistic;
  stop_reason?: string;
  stop_source?: string;
  workflow_phase?: string;
  workflow_error?: string;
  sync_status?: string;
  sync_scope_id?: string;
  sync_error?: string;
  archived?: boolean;
  update_time?: string;
  update_at?: string;
}

export interface StageItem {
  _id: string;
  task_id: string;
  stage: string;
  status: string;
  start_time?: string;
  end_time?: string;
  elapsed?: number;
  run_count?: number;
  input_count?: number;
  output_count?: number;
  error_count?: number;
  error?: string;
  warning?: string;
  skip_reason?: string;
  partial_reason?: string;
  extra?: Record<string, unknown>;
  index: number;
  display_name: string;
  status_display?: string;
  completion_percent?: string;
  source_health?: unknown;
  message?: string;
}

/* ------------------------------------------------------------------ 任务策略 */

export interface PolicyDomainConfig {
  domain_brute: boolean;
  domain_brute_type: string;
  alt_dns: boolean;
  arl_search: boolean;
  dns_query_plugin: boolean;
  wayback_backtrack: boolean;
  bface_discover: boolean;
  bing_deep: boolean;
  findvhost: boolean;
  shadow_asset: boolean;
}

export interface PolicyIpConfig {
  port_scan: boolean;
  port_scan_type: string;
  service_detection: boolean;
  os_detection: boolean;
  ssl_cert: boolean;
  skip_scan_cdn_ip: boolean;
  port_custom: string;
  host_timeout_type: string;
  host_timeout: number;
  port_parallelism: number;
  port_min_rate: number;
  exclude_ports: string;
}

export interface PolicySiteConfig {
  site_identify: boolean;
  site_capture: boolean;
  search_engines: boolean;
  site_spider: boolean;
  web_info_hunter: boolean;
  js_deep: boolean;
  framework_probe: boolean;
  ai_judge: boolean;
}

export interface PolicyData {
  domain_config: PolicyDomainConfig;
  ip_config: PolicyIpConfig;
  site_config: PolicySiteConfig;
  file_leak: boolean;
  npoc_service_detection: boolean;
  /** nuclei 模板 POC 扫描（finalize 阶段，目标为任务内发现的站点） */
  poc_scan: boolean;
  scope_config: { scope_id: string };
}

export interface PolicyItem {
  _id: string;
  name: string;
  desc: string | null;
  policy: PolicyData;
  update_date: string;
}

/** 与后端 /api/policy/add/ 的服务端默认值一致 */
export const POLICY_DEFAULTS: PolicyData = {
  domain_config: {
    domain_brute: true,
    domain_brute_type: "big",
    alt_dns: true,
    arl_search: true,
    dns_query_plugin: false,
    wayback_backtrack: false,
    bface_discover: false,
    bing_deep: false,
    findvhost: false,
    shadow_asset: false,
  },
  ip_config: {
    port_scan: true,
    port_scan_type: "test",
    service_detection: false,
    os_detection: false,
    ssl_cert: false,
    skip_scan_cdn_ip: true,
    port_custom: "80,443",
    host_timeout_type: "default",
    host_timeout: 900,
    port_parallelism: 32,
    port_min_rate: 60,
    exclude_ports: "",
  },
  site_config: {
    site_identify: false,
    site_capture: false,
    search_engines: false,
    site_spider: false,
    web_info_hunter: false,
    js_deep: false,
    framework_probe: false,
    ai_judge: false,
  },
  file_leak: false,
  npoc_service_detection: false,
  poc_scan: false,
  scope_config: { scope_id: "" },
};

export const PORT_SCAN_TYPES = [
  { value: "test", label: "测试（常见端口）" },
  { value: "top100", label: "Top 100" },
  { value: "top1000", label: "Top 1000" },
  { value: "all", label: "全端口" },
  { value: "custom", label: "自定义" },
];

export const DOMAIN_BRUTE_TYPES = [
  { value: "big", label: "大字典" },
  { value: "small", label: "小字典" },
  { value: "test", label: "测试" },
  { value: "no", label: "不爆破" },
];

/** 执行图的一个节点 */
export interface GraphNode {
  stage: string;
  name: string;
  /** enabled / disabled / auto */
  state: string;
}

export interface PolicyGraph {
  policy_id: string;
  name: string;
  graph: {
    phases: Array<{ phase: string; nodes: GraphNode[] }>;
    edges: Array<{ from: string; to: string }>;
    summary: { total_stages: number; enabled: number; disabled: number; auto: number; registered: number };
  };
}

/* ------------------------------------------------------------------ 资产分组 */

export interface ScopeItem {
  _id: string;
  name: string;
  scope_type: "domain" | "ip";
  /** 逗号拼接的字符串 */
  scope: string;
  scope_array: string[];
  black_scope: string;
  black_scope_array: string[];
}

/* ------------------------------------------------------------------ 计划任务 */

export interface TaskScheduleItem {
  _id: string;
  name: string;
  target: string;
  task_tag: string;
  /** future_scan 定时单次 / recurrent_scan 周期 */
  schedule_type: string;
  policy_id: string;
  policy_name: string;
  cron: string;
  start_date: string;
  next_run_date: string;
  /** scheduled / stop / done / error */
  status: string;
  run_number: number;
  last_run_time: number;
  last_run_date: string;
  [key: string]: unknown;
}

/* -------------------------------------------------------- GitHub 泄露监控 */

export interface GithubSchedulerItem {
  _id: string;
  name: string;
  keyword: string;
  cron: string;
  next_run_date: string;
  /** running / stop */
  status: string;
  run_number: number;
  last_run_date: string;
  [key: string]: unknown;
}

export interface GithubTaskItem {
  _id: string;
  name: string;
  keyword: string;
  start_time: string;
  end_time: string;
  /** waiting / done / error / stop */
  status: string;
  [key: string]: unknown;
}

export interface GithubResultItem {
  _id: string;
  path: string;
  repo_full_name: string;
  human_content: string;
  keyword: string;
  github_scheduler_id?: string;
  github_task_id?: string;
  [key: string]: unknown;
}

/* ------------------------------------------------------------------ 指纹 */

export interface FingerprintItem {
  _id: string;
  name: string;
  /** 人写规则：body="关键字" || title="标题"，与后端 parse_human_rule 一致 */
  human_rule: string;
  update_date: string;
  [key: string]: unknown;
}

export interface StatFingerItem {
  _id: string;
  name: string;
  cnt: number;
  task_id?: string;
  [key: string]: unknown;
}

/* ------------------------------------------------------------------ 资产
   Mongo 没有固定表结构，这里只列界面用到的字段；其余字段通过索引签名原样保留，
   详情抽屉里可以直接展示。 */

export interface DomainItem {
  _id: string;
  domain: string;
  /** CNAME 目标或 IP */
  record?: string;
  ips?: string[];
  /** A / CNAME / UNKNOWN */
  type?: string;
  fld?: string;
  task_id?: string;
  source?: string;
  sources?: string[];
  cdn_name?: string;
  waf_name?: string;
  resolve_status?: string;
  save_date?: string;
  update_date?: string;
  [key: string]: unknown;
}

export interface SiteFinger {
  name: string;
  confidence?: string | number;
  version?: string;
}

export interface SiteItem {
  _id: string;
  site: string;
  hostname?: string;
  title?: string;
  status?: number;
  status_code?: number;
  ip?: string;
  http_server?: string;
  webserver?: string;
  finger?: SiteFinger[];
  favicon?: { hash?: string; url?: string };
  tag?: string[] | string;
  task_id?: string;
  source?: string;
  sources?: string[];
  /** 带签名的截图路径，形如 /image/<task>/<file>.jpg?sign=…（接口实际挂在 /api 下） */
  screenshot?: string;
  cdn_name?: string;
  waf_name?: string;
  spa_framework?: string;
  quality_state?: string;
  save_date?: string;
  update_date?: string;
  [key: string]: unknown;
}

export interface PortInfo {
  port_id: number;
  service_name?: string;
  version?: string;
  protocol?: string;
  product?: string;
}

export interface IpItem {
  _id: string;
  ip: string;
  domain?: string[];
  port_info?: PortInfo[];
  os_info?: { name?: string };
  /** PUBLIC / PRIVATE */
  ip_type?: string;
  task_id?: string;
  cdn_name?: string;
  geo_asn?: { number?: number; organization?: string };
  geo_city?: { city?: string; region_name?: string; country_name?: string };
  save_date?: string;
  [key: string]: unknown;
}

export interface CertDetail {
  subject_dn?: string;
  issuer_dn?: string;
  serial_number?: string;
  signature_algorithm?: string;
  validity?: { start?: string; end?: string; expired?: boolean };
  subject?: { common_name?: string; organizational?: string; country?: string };
  issuer?: { common_name?: string; organizational?: string; country?: string };
  fingerprint?: { sha1?: string; sha256?: string; md5?: string };
  extensions?: Record<string, string>;
  [key: string]: unknown;
}

export interface CertItem {
  _id: string;
  ip: string;
  port?: number;
  task_id?: string;
  cert?: CertDetail;
  source?: string;
  target?: string;
  matched?: string[];
  save_date?: string;
  [key: string]: unknown;
}

export interface UrlItem {
  _id: string;
  url: string;
  site?: string;
  title?: string;
  status_code?: number;
  content_length?: number;
  url_type?: string;
  source?: string;
  task_id?: string;
  [key: string]: unknown;
}

export interface FileleakItem {
  _id: string;
  url: string;
  site?: string;
  title?: string;
  status_code?: number;
  content_length?: number;
  /** ffuf / wayback / bing / framework_probe */
  scanner?: string;
  source?: string;
  redirect_url?: string;
  redirect_host?: string;
  redirect_type?: string;
  final_url?: string;
  task_id?: string;
  save_date?: string;
  [key: string]: unknown;
}

/** 资产线索（WEB Info Hunter 从页面与 JS 里抽出的线索） */
export interface ClueItem {
  _id: string;
  /** 规则标识，例如 all_url */
  record_type?: string;
  content?: string;
  site?: string;
  source?: string;
  sources?: string[];
  collector?: string;
  evidence_type?: string;
  url_site?: string;
  discovered_from?: string;
  task_id?: string;
  save_date?: string;
  [key: string]: unknown;
}

export interface CipItem {
  _id: string;
  cidr_ip?: string;
  ip_count?: number;
  domain_count?: number;
  task_id?: string;
  save_date?: string;
  update_date?: string;
  [key: string]: unknown;
}

export interface ServiceItem {
  _id: string;
  service_name?: string;
  service_info?: {
    ip?: string;
    port_id?: number;
    version?: string;
    product?: string;
  };
  task_id?: string;
  save_date?: string;
  update_date?: string;
  [key: string]: unknown;
}

export interface NpocServiceItem {
  _id: string;
  scheme?: string;
  host?: string;
  port?: string;
  target?: string;
  task_id?: string;
  save_date?: string;
  update_date?: string;
  [key: string]: unknown;
}

/* ------------------------------------------------------------------ 数据源接入 */

/** 单个数据源（厂商）的掩码视图，字段见 app/services/integration.py VENDORS */
export interface VendorItem {
  vendor: string;
  name: string;
  configured: boolean;
  /** 字段键 -> 掩码值（未配置为空串） */
  values: Record<string, string>;
  field_defs: Array<{ key: string; label: string }>;
  testable: boolean;
  hint: string;
  /** 有被动收集开关的厂商才有 */
  enabled?: boolean;
  enable_hint?: string;
}

export interface VendorGroup {
  group: string;
  name: string;
  items: VendorItem[];
}

export interface IntegrationView {
  groups: VendorGroup[];
  keyless_sources: Array<{ vendor: string; name: string }>;
}

/** 敏感值是否掩码过：形如 abcd****5678 或 **** */
export function looksMasked(value: string): boolean {
  return value.length > 0 && (value.includes("****") || value === "****");
}

/* ------------------------------------------------------------------ AI 研判 */

export interface AIProvider {
  id: string;
  name: string;
  /** openai（OpenAI 兼容）| anthropic */
  format: string;
  base_url: string;
  model: string;
  api_key_masked: string;
  configured: boolean;
}

export interface AIConfigView {
  enable: boolean;
  active_id: string;
  providers: AIProvider[];
  ready: boolean;
}

/* ------------------------------------------------------------------ 通知渠道 */

export interface NotifyChannel {
  configured: boolean;
  /** 展示名 -> 掩码值/明文 */
  values: Record<string, string>;
}

export interface NotifyView {
  dingding: NotifyChannel;
  feishu: NotifyChannel;
  wxwork: NotifyChannel;
  webhook: NotifyChannel;
  email: NotifyChannel;
}

/* ------------------------------------------------------------------ 会话池 */

/** app/services/session_pool.py pool_status()，不含加密 state 本体 */
export interface SessionAccountItem {
  source: string;
  account: string;
  /** ok 有效 / expired 失效（登记后未录入为 expired） */
  status: string;
  last_error: string;
  cookie_names: string[];
  /** JWT exp 的 Unix 秒；0 表示未知 */
  expires_hint: number;
  updated_ts: number;
  updated_date: string;
  last_check_ts: number;
}

/** /window/ 返回的 noVNC 连接信息 */
export interface SessionWindowInfo {
  ws_port: number;
  vnc_port: number;
  login_url: string;
  reused: boolean;
}

export interface SessionWindowStatus {
  source: string;
  account: string;
  ws_port: number;
  login_url: string;
  started_ts: number;
}

/* ------------------------------------------------------------------ 报告中心 */

export interface ReportItem {
  _id: string;
  scope_id: string;
  scope_name: string;
  filename: string;
  size: number;
  counts?: Record<string, number>;
  /** LLM 执行摘要（Markdown 文本），未用 LLM 时为空 */
  summary?: string;
  llm_used?: boolean;
  create_date: string;
  create_ts: number;
}

/** 报告生成 job 的进度视图 */
export interface ReportJob {
  status: "waiting" | "running" | "done" | "error";
  progress_done?: number;
  /** waiting / collect / xlsx / llm_summary / done / error */
  current?: string;
  scope_id?: string;
  scope_name?: string;
  report_id?: string;
  error?: string;
}

/* ------------------------------------------------------------------ 变化历史 */

/** 单维度的变化计数（列表摘要用） */
export interface DiffSectionSummary {
  added_total: number;
  removed_total: number;
  changed_total?: number;
  /** 仅证书维度有：新进入临期/过期窗口的 host 数 */
  expiring_total?: number;
}

/** /api/monitor_diff/list/ 的行 */
export interface MonitorDiffItem {
  _id: string;
  job_id?: string;
  scope_id?: string;
  /** domain / ip（监控任务来源），见 app/tasks/scheduler.py */
  source?: string;
  target?: string;
  run_date?: string;
  run_number?: number;
  /** 维度键 -> 计数（domains/ports/sites/titles/certs/apps） */
  summary: Record<string, DiffSectionSummary>;
}

/** 详情里单个维度的截断清单 */
export interface DiffSection {
  added: string[];
  removed: string[];
  changed?: string[];
  expiring?: string[];
  added_total: number;
  removed_total: number;
  changed_total?: number;
  expiring_total?: number;
}

/** /api/monitor_diff/detail/ 返回的 diff 文档 */
export interface MonitorDiffDetail {
  job_id?: string;
  scope_id?: string;
  source?: string;
  task_id?: string | null;
  target?: string;
  run_date?: string;
  run_number?: number;
  diff: Record<string, DiffSection>;
}

/* ------------------------------------------------------------------ 企业信息（风鸟） */

/** GET /api/fengniao/config/ */
export interface FengniaoConfigView {
  configured: boolean;
  masked: string;
  /** JWT 过期时间文本，未配置/解析失败为空串 */
  exp_text: string;
}

/** GET /api/fengniao/search/ 的行 */
export interface SearchEntItem {
  entName: string;
  entid: string;
  entStatus?: string;
}

/** GET /api/fengniao/job/ 的任务进度（params 已被后端剔除） */
export interface FengniaoJobDoc {
  _id: string;
  keyword?: string;
  status: "queued" | "running" | "done" | "error";
  progress_done?: number;
  progress_current?: string;
  progress_depth?: number;
  result_group_id?: string;
  new_domain_count?: number;
  error?: string;
  create_time?: string;
  start_time?: string;
  end_time?: string;
}

/** GET /api/fengniao/groups/ 的行 */
export interface FengniaoGroupItem {
  id: string;
  root_name?: string;
  company_count: number;
  domain_count: number;
  app_count: number;
  mini_count: number;
  failed_count: number;
  create_time?: string;
}

/** icp 行（riskbird 原始行，取展示用字段） */
export interface IcpRow {
  hostname?: string;
  icpnum?: string;
  webname?: string;
  [key: string]: unknown;
}

export interface AppRow {
  appname?: string;
  downloadCountLevel?: string;
  [key: string]: unknown;
}

export interface MiniRow {
  name?: string;
  cate?: string;
  [key: string]: unknown;
}

/** 集团节点：一家企业及其备案/APP/小程序台账 */
export interface FengniaoNode {
  entid: string;
  entName?: string;
  depth: number;
  parent_entid?: string | null;
  path?: string;
  invest_ratio?: string | null;
  icp: IcpRow[];
  app: AppRow[];
  miniprogram: MiniRow[];
  error?: string | null;
  /** 已执行入组后的回填标记 */
  asset_saved?: boolean;
  asset_scope_id?: string;
}

/** GET /api/fengniao/group/ 的完整集团文档 */
export interface FengniaoGroupDoc {
  _id: string;
  root?: { entid?: string; entName?: string; keyword?: string };
  companies: FengniaoNode[];
  edges?: Array<{
    from_entid?: string;
    from_name?: string;
    to_entid?: string;
    to_name?: string;
    directProp?: string | null;
    allProp?: string | null;
  }>;
  failed?: Array<{ entid?: string; entName?: string; error?: string }>;
  job_id?: string;
  create_time?: string;
}

/** POST /api/fengniao/attach_scope/ 的结果 */
export interface AttachResult {
  scope_id: string;
  task_id: string;
  new_domain_count: number;
  host_count: number;
  company_count: number;
}

/* ------------------------------------------------------------------ 运行状态 */

/** 单条 celery 队列的深度（GET /api/stats/runtime/，队列为 null 表示查询失败） */
export interface RuntimeQueueDepth {
  messages: number;
  consumers: number;
}

/** GET /api/stats/runtime/ */
export interface RuntimeView {
  mongo_ok: boolean;
  broker_ok: boolean;
  workers: Array<{ name: string; ok: boolean }>;
  queues: Record<string, RuntimeQueueDepth | null>;
  scheduler?: {
    monitor_running?: number;
    dispatch_errors?: number;
    last_run_date?: string;
    schedule_running?: number;
  };
  /** 与仪表盘 summary 的 health 段同构 */
  health?: SummaryHealth;
  recent_errors?: Array<{
    name?: string;
    target?: string;
    end_time?: string;
    reason?: string;
  }>;
}

/* ------------------------------------------------------------------ POC 库 */

export type PocSeverity = "critical" | "high" | "medium" | "low" | "info";

/** nuclei 模板索引行（GET /api/poc/list/，path 字段后端已剔除） */
export interface PocTemplate {
  _id: string;
  template_id: string;
  name: string;
  severity: PocSeverity;
  severity_order?: number;
  tags: string[];
  description?: string;
  cve_ids?: string[];
  enabled: boolean;
  source?: string;
  create_date?: string;
  update_date?: string;
}

/** GET /api/poc/stats/ */
export interface PocStats {
  total: number;
  enabled: number;
  by_severity: Record<string, number>;
  top_tags: Array<{ tag: string; count: number }>;
}

/** poc_result 集合的命中行 */
export interface PocHit {
  _id: string;
  task_id: string;
  scope_id?: string;
  target?: string;
  template_id?: string;
  template_url?: string;
  name?: string;
  severity: string;
  matched_at?: string;
  curl_command?: string;
  create_date?: string;
}
