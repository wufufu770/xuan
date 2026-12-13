/** 任务策略数据的整理：补默认值、拍平成开关、生成列表里的摘要。 */
import { POLICY_DEFAULTS, type PolicyData, type PolicyDomainConfig, type PolicyIpConfig, type PolicySiteConfig } from "./types";
import { stageState, type StageState } from "./stageState";
import { STAGES } from "./task";

function section<T extends object>(value: Partial<T> | null | undefined, defaults: T): T {
  return { ...defaults, ...(value ?? {}) } as T;
}

/** 老策略可能缺键或没有新加的开关：按后端默认值补齐 */
export function normalizePolicy(raw: Partial<PolicyData> | null | undefined): PolicyData {
  const source = raw ?? {};
  return {
    domain_config: section<PolicyDomainConfig>(source.domain_config, POLICY_DEFAULTS.domain_config),
    ip_config: section<PolicyIpConfig>(source.ip_config, POLICY_DEFAULTS.ip_config),
    site_config: section<PolicySiteConfig>(source.site_config, POLICY_DEFAULTS.site_config),
    file_leak: source.file_leak ?? POLICY_DEFAULTS.file_leak,
    npoc_service_detection: source.npoc_service_detection ?? POLICY_DEFAULTS.npoc_service_detection,
    poc_scan: source.poc_scan ?? POLICY_DEFAULTS.poc_scan,
    scope_config: { scope_id: source.scope_config?.scope_id ?? "" },
  };
}

/** 与后端 engine_graph 的合并方式一致：ip、site 的键补进来，同名键以 domain_config 为准 */
export function flatOptions(policy: PolicyData): Record<string, unknown> {
  return {
    ...policy.ip_config,
    ...policy.site_config,
    ...policy.domain_config,
    file_leak: policy.file_leak,
    npoc_service_detection: policy.npoc_service_detection,
    poc_scan: policy.poc_scan,
  };
}

export function policyStageStates(policy: PolicyData): Record<string, StageState> {
  const options = flatOptions(policy);
  return Object.fromEntries(STAGES.map((item) => [item.stage, stageState(item.stage, item.option, options)]));
}

const FEATURE_LABELS: Array<[keyof PolicyDomainConfig | keyof PolicyIpConfig | keyof PolicySiteConfig | "file_leak" | "npoc_service_detection" | "poc_scan", string]> = [
  ["domain_brute", "域名爆破"],
  ["alt_dns", "DNS 智能生成"],
  ["arl_search", "历史查询"],
  ["dns_query_plugin", "被动收集"],
  ["wayback_backtrack", "Wayback"],
  ["bing_deep", "Bing 深搜"],
  ["findvhost", "Host 碰撞"],
  ["shadow_asset", "影子资产"],
  ["port_scan", "端口扫描"],
  ["ssl_cert", "证书获取"],
  ["site_identify", "站点识别"],
  ["site_capture", "截图"],
  ["site_spider", "爬虫"],
  ["search_engines", "搜索引擎"],
  ["web_info_hunter", "WIH"],
  ["js_deep", "JS 分析"],
  ["ai_judge", "AI 研判"],
  ["file_leak", "目录扫描"],
  ["npoc_service_detection", "协议识别"],
  ["poc_scan", "POC 扫描"],
];

const PORT_LABEL: Record<string, string> = { test: "测试", top100: "Top100", top1000: "Top1000", all: "全端口", full: "全端口", custom: "自定义" };

/** 列表里的一行摘要：列出启用的能力，端口范围跟在端口扫描后面 */
export function policySummary(policy: PolicyData, limit = 6): { items: string[]; more: number } {
  const flat = flatOptions(policy) as Record<string, unknown>;
  const items: string[] = [];
  for (const [key, label] of FEATURE_LABELS) {
    if (!flat[key]) continue;
    items.push(key === "port_scan" ? `${label}·${PORT_LABEL[String(flat.port_scan_type)] ?? flat.port_scan_type}` : label);
  }
  return { items: items.slice(0, limit), more: Math.max(0, items.length - limit) };
}

/** 端口列表校验：80,443,1000-2000 */
export function validPortList(text: string): boolean {
  return /^\d{1,5}(-\d{1,5})?(\s*,\s*\d{1,5}(-\d{1,5})?)*$/.test(text.trim());
}

/** 排除端口校验：每段 0–65535，范围起止有序 */
export function validExcludePorts(text: string): boolean {
  const value = text.trim();
  if (!value) return true;
  return value.split(",").every((part) => {
    const match = /^\s*(\d{1,5})(?:\s*-\s*(\d{1,5}))?\s*$/.exec(part);
    if (!match) return false;
    const low = Number(match[1]);
    const high = match[2] ? Number(match[2]) : low;
    return low <= 65535 && high <= 65535 && low <= high;
  });
}
