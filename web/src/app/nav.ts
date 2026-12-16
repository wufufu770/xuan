/**
 * 导航定义。顺序即侧栏顺序；keywords 供命令面板检索。
 * 路径用 hash 路由，一级路径保持与旧书签兼容（/admin/... 会在路由层重定向）。
 */
import type { LucideIcon } from "lucide-react";
import {
  Activity,
  AppWindow,
  Bell,
  Building2,
  CalendarClock,
  Crosshair,
  Database,
  FileText,
  Fingerprint,
  FlaskConical,
  FolderTree,
  History,
  Github,
  KeyRound,
  LayoutDashboard,
  Settings as SettingsIcon,
  SlidersHorizontal,
  Terminal,
  Users,
} from "lucide-react";

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  keywords?: string;
  /** 仅管理员可见 */
  adminOnly?: boolean;
}

export interface NavGroup {
  title: string;
  items: NavItem[];
}

export const NAV: NavGroup[] = [
  {
    title: "总览",
    items: [{ to: "/dashboard", label: "仪表盘", icon: LayoutDashboard, keywords: "dashboard 概览 统计" }],
  },
  {
    title: "侦察",
    items: [
      { to: "/tasks", label: "任务", icon: Crosshair, keywords: "task 扫描 作业" },
      { to: "/policies", label: "任务策略", icon: SlidersHorizontal, keywords: "policy 配置 模板" },
      { to: "/schedules", label: "计划任务", icon: CalendarClock, keywords: "schedule 定时 周期" },
      { to: "/github", label: "GitHub 泄露监控", icon: Github, keywords: "github 泄露 监控 代码 搜索 关键字" },
      { to: "/poc", label: "POC 库", icon: FlaskConical, keywords: "poc nuclei 漏洞 模板 插件" },
    ],
  },
  {
    title: "资产",
    items: [
      { to: "/assets/domain", label: "资产库", icon: Database, keywords: "asset domain site ip cert 域名 站点 证书 文件泄漏 敏感接口" },
      { to: "/scopes", label: "资产分组", icon: FolderTree, keywords: "scope 分组 项目" },
      { to: "/enterprise", label: "企业信息", icon: Building2, keywords: "fengniao 风鸟 企业 备案" },
      { to: "/changes", label: "变化历史", icon: History, keywords: "diff 变更 新增 下线" },
    ],
  },
  {
    title: "配置",
    items: [
      { to: "/sources", label: "数据源与凭证", icon: KeyRound, keywords: "fofa hunter quake zoomeye shodan 引擎 凭证 key ai 集成 接入" },
      { to: "/fingerprints", label: "指纹库", icon: Fingerprint, keywords: "finger 指纹 识别" },
      { to: "/notify", label: "通知设置", icon: Bell, keywords: "notify webhook 钉钉 企业微信 邮件" },
      { to: "/sessions", label: "会话池", icon: AppWindow, keywords: "session 登录 cookie" },
      { to: "/agent", label: "Agent / MCP", icon: Terminal, keywords: "agent mcp 工具 对话" },
      { to: "/settings", label: "平台设置", icon: SettingsIcon, keywords: "settings 设置 ai 模型 能力 自检 配置" },
    ],
  },
  {
    title: "系统",
    items: [
      { to: "/reports", label: "报告中心", icon: FileText, keywords: "report 导出 报告" },
      { to: "/users", label: "用户与角色", icon: Users, keywords: "user 用户 角色 权限 rbac", adminOnly: true },
      { to: "/runtime", label: "运行状态", icon: Activity, keywords: "health queue worker celery 执行图 健康" },
    ],
  },
];

/** 资产库的页签：路由末段即页签名 */
export const ASSET_TABS = [
  { key: "domain", label: "域名" },
  { key: "site", label: "站点" },
  { key: "ip", label: "IP" },
  { key: "cert", label: "证书" },
  { key: "url", label: "URL" },
  { key: "fileleak", label: "文件泄漏" },
  { key: "sensitive", label: "敏感接口" },
  { key: "clue", label: "资产线索" },
  { key: "cip", label: "C 段" },
  { key: "service", label: "服务" },
  { key: "npoc", label: "协议识别" },
  { key: "supply", label: "供应链" },
] as const;

export type AssetTab = (typeof ASSET_TABS)[number]["key"];

/** 给一个路径找到所属导航项（资产库的页签路径都在 /assets 之下） */
export function matchNav(pathname: string): NavItem | undefined {
  let hit: NavItem | undefined;
  for (const group of NAV) {
    for (const item of group.items) {
      const prefix = item.to === "/assets/domain" ? "/assets" : item.to;
      if (pathname === prefix || pathname.startsWith(`${prefix}/`)) {
        if (!hit || item.to.length > hit.to.length) hit = item;
      }
    }
  }
  return hit;
}

export function navGroupOf(item: NavItem | undefined) {
  return item ? NAV.find((group) => group.items.includes(item)) : undefined;
}
