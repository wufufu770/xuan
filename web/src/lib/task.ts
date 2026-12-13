/**
 * 任务与阶段的展示规则。
 *
 * 后端约定：任务的 status 只有 waiting / done / stop / error 四个固定值，
 * 运行中时 status 存的是「当前正在执行的阶段名」，所以判断运行中要用排除法。
 */
import type { DotTone } from "../ui";

export type StageGroup = "light" | "heavy_top" | "heavy_full" | "post" | "post_finalize";

export const STAGE_GROUP_LABEL: Record<StageGroup, string> = {
  light: "初步发现",
  heavy_top: "Top 端口探测",
  heavy_full: "全量采集",
  post: "后置分析",
  post_finalize: "收尾同步",
};

export const STAGE_GROUP_ORDER: StageGroup[] = ["light", "heavy_top", "heavy_full", "post", "post_finalize"];

/** [阶段标识, 显示名, 所属分组, 控制它的策略开关] */
const STAGE_TABLE: Array<[string, string, StageGroup, string?]> = [
  ["domain_brute", "域名爆破", "light", "domain_brute"],
  ["dns_query_plugin", "被动收集", "light", "dns_query_plugin"],
  ["arl_search", "ARL 历史查询", "light", "arl_search"],
  ["search_engines", "搜索引擎调用", "light", "search_engines"],
  ["dns_auxiliary", "DNS 补充发现", "light"],
  ["alt_dns", "DNS 智能生成", "light", "alt_dns"],
  ["cert_candidate_verify", "证书候选验证", "light", "cert_candidate_verify"],
  ["asset_seed_probe", "资产种子探活", "light"],
  ["known_service_seed", "测绘端口探活", "light"],
  ["asset_seed_prefill", "种子结果预入库", "light"],
  ["port_scan_top1000", "Top1000 端口扫描", "heavy_top", "port_scan"],
  ["ssl_cert_top1000", "Top1000 证书获取", "heavy_top", "ssl_cert"],
  ["port_scan", "端口扫描", "heavy_full", "port_scan"],
  ["port_scan_full", "全端口补扫", "heavy_full", "port_scan"],
  ["ssl_cert", "SSL 证书获取", "heavy_full", "ssl_cert"],
  ["ssl_cert_full", "全端口证书补充", "heavy_full", "ssl_cert"],
  ["save_ip_info", "IP 信息保存", "heavy_full"],
  ["find_site", "站点发现", "heavy_full", "site_identify"],
  ["fetch_site", "站点详情采集", "heavy_full", "site_identify"],
  ["site_capture", "站点截图", "heavy_full", "site_capture"],
  ["site_spider", "站点爬虫", "heavy_full", "site_spider"],
  ["runtime_artifact", "运行时资源归档", "heavy_full"],
  ["web_info_hunter", "WIH 调用", "heavy_full", "web_info_hunter"],
  ["site_spider_domain_update", "爬虫域名回流", "heavy_full", "site_spider"],
  ["wih_domain_update", "WIH 域名回流", "heavy_full", "web_info_hunter"],
  ["entry_feedback_spider", "入口反馈爬虫", "heavy_full"],
  ["entry_feedback_runtime_artifact", "入口反馈运行时归档", "heavy_full"],
  ["entry_feedback_wih", "入口反馈 WIH", "heavy_full"],
  ["entry_feedback_domain_update", "入口反馈域名回流", "heavy_full"],
  ["post_dns_feedback", "后置 DNS 智能反馈", "heavy_full"],
  ["post_dns_feedback_domain_update", "后置 DNS 域名回流", "heavy_full"],
  ["discovery_delta", "后置资产增量闭环", "heavy_full"],
  ["discovery_delta_port_scan", "增量端口扫描", "heavy_full"],
  ["discovery_delta_port_scan_top1000", "增量 Top1000 端口扫描", "heavy_full"],
  ["discovery_delta_port_scan_full", "增量全端口补扫", "heavy_full"],
  ["discovery_delta_ssl", "增量 SSL 证书获取", "heavy_full"],
  ["discovery_delta_fetch_site", "增量站点详情采集", "heavy_full"],
  ["discovery_delta_spider", "增量站点爬虫", "heavy_full"],
  ["discovery_delta_runtime_artifact", "增量运行时归档", "heavy_full"],
  ["discovery_delta_wih", "增量 WIH 调用", "heavy_full"],
  ["discovery_delta_domain_update", "增量域名回流", "heavy_full"],
  ["bface_discover", "B 面发现", "heavy_full"],
  ["file_leak", "目录扫描", "post", "file_leak"],
  ["wayback_backtrack", "Wayback 历史回溯", "post"],
  ["bing_deep", "Bing 深度搜索", "post"],
  ["js_deep", "JS 深度分析", "post"],
  ["framework_probe", "框架驱动探测", "post"],
  ["shadow_tag", "影子资产识别", "post"],
  ["ai_judge", "AI 资产研判", "post"],
  ["poc_scan", "POC 扫描（nuclei）", "post_finalize", "poc_scan"],
  ["npoc_service_detection", "服务协议识别", "post_finalize", "npoc_service_detection"],
  ["findvhost", "Host 碰撞", "post_finalize"],
  ["common_run", "统计同步", "post_finalize"],
];

export interface StageInfo {
  stage: string;
  name: string;
  group: StageGroup;
  option?: string;
}

export const STAGES: StageInfo[] = STAGE_TABLE.map(([stage, name, group, option]) => ({ stage, name, group, option }));

export const STAGE_INFO: Record<string, StageInfo> = Object.fromEntries(STAGES.map((item) => [item.stage, item]));

/** 阶段标识 → 中文显示名；未知阶段原样返回 */
export function stageLabel(stage: string | null | undefined): string {
  if (!stage) return "—";
  return STAGE_INFO[stage]?.name ?? stage;
}

export type TaskPhase = "waiting" | "running" | "done" | "stop" | "error";

export function taskPhase(status: string | null | undefined): TaskPhase {
  switch (status) {
    case "waiting":
    case "done":
    case "stop":
    case "error":
      return status;
    default:
      return "running";
  }
}

/** 排队中或运行中：可以停止，不能删除 */
export function isTaskActive(status: string | null | undefined): boolean {
  const phase = taskPhase(status);
  return phase === "waiting" || phase === "running";
}

export interface StatusView {
  tone: DotTone;
  label: string;
  pulse: boolean;
}

export function taskStatusView(status: string | null | undefined): StatusView {
  switch (taskPhase(status)) {
    case "waiting":
      return { tone: "amber", label: "排队中", pulse: true };
    case "running":
      return { tone: "azure", label: `运行中 · ${stageLabel(status)}`, pulse: true };
    case "done":
      return { tone: "jade", label: "已完成", pulse: false };
    case "error":
      return { tone: "rose", label: "失败", pulse: false };
    default:
      return { tone: "dim", label: "已停止", pulse: false };
  }
}

export function stageStatusView(status: string | null | undefined): StatusView {
  switch (status) {
    case "running":
      return { tone: "azure", label: "运行中", pulse: true };
    case "done":
      return { tone: "jade", label: "完成", pulse: false };
    case "done_with_warnings":
      return { tone: "jade", label: "完成（有告警）", pulse: false };
    case "partial":
      return { tone: "amber", label: "部分完成", pulse: false };
    case "deferred":
      return { tone: "amber", label: "等待续跑", pulse: false };
    case "error":
      return { tone: "rose", label: "失败", pulse: false };
    case "stop":
      return { tone: "dim", label: "已停止", pulse: false };
    default:
      return { tone: "dim", label: status || "未执行", pulse: false };
  }
}

/** 列表里的状态筛选。后端没有「运行中」这个值，运行中要靠排除法 */
export const TASK_FILTERS = [
  { key: "all", label: "全部" },
  { key: "running", label: "运行中" },
  { key: "waiting", label: "排队中" },
  { key: "done", label: "已完成" },
  { key: "stop", label: "已停止" },
  { key: "error", label: "失败" },
] as const;

export type TaskFilter = (typeof TASK_FILTERS)[number]["key"];
