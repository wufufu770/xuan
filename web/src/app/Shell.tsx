/**
 * 应用外壳：侧栏导航 + 顶栏 + 内容区。
 * 顶栏面包屑的末段由页面通过 useShellTitle 覆盖（例如任务详情显示任务名）。
 */
import * as React from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import * as Menu from "@radix-ui/react-dropdown-menu";
import * as Tooltip from "@radix-ui/react-tooltip";
import { ChevronsLeft, ChevronsRight, ChevronDown, KeyRound, LogOut, Search, type LucideIcon } from "lucide-react";
import { NAV, matchNav, navGroupOf } from "./nav";
import { ROLE_LABEL, useAuth } from "./auth";
import { Seal } from "./Seal";
import { CommandPalette } from "./CommandPalette";
import { LiveTasks } from "./LiveTasks";
import { ChangePasswordDialog } from "../pages/ChangePasswordDialog";
import { Kbd } from "../ui";
import { useLocalStorage } from "../lib/hooks";

const TitleContext = React.createContext<(title: string) => void>(() => undefined);

/** 页面声明自己的标题：同时更新顶栏面包屑与浏览器标签页 */
export function useShellTitle(title: string) {
  const setTitle = React.useContext(TitleContext);
  React.useEffect(() => {
    setTitle(title);
    document.title = `${title} · 玄览`;
    return () => {
      setTitle("");
      document.title = "玄览";
    };
  }, [title, setTitle]);
}

const LEGACY: Record<string, string> = {
  dashboard: "/dashboard",
  library: "/assets/domain",
  tasks: "/tasks",
  scopes: "/scopes",
  enterprise: "/enterprise",
  risks: "/poc",
  schedules: "/schedules",
  policy: "/policies",
  fingerprint: "/fingerprints",
  ai: "/sources/ai",
};

/** 兼容旧控制台的 /admin/<页面> 书签 */
export function LegacyRedirect() {
  const location = useLocation();
  const key = location.pathname.split("/")[2] ?? "dashboard";
  return <Link to={LEGACY[key] ?? "/dashboard"} replace />;
}

function SidebarItem({ to, label, icon: Icon, count, rail }: { to: string; label: string; icon: LucideIcon; count?: number; rail: boolean }) {
  const { pathname } = useLocation();
  // 资产库的页签路径在 /assets 之下，按导航前缀判断高亮（与 matchNav 一致）
  const prefix = to === "/assets/domain" ? "/assets" : to;
  const active = pathname === prefix || pathname.startsWith(`${prefix}/`);
  const link = (
    <NavLink to={to} className={() => `sb__item${active ? " is-active" : ""}`}>
      <Icon size={15} strokeWidth={1.75} />
      <span className="sb__label">{label}</span>
      {typeof count === "number" && count > 0 && <span className="sb__count">{count}</span>}
    </NavLink>
  );
  if (!rail) return link;
  return (
    <Tooltip.Root>
      <Tooltip.Trigger asChild>{link}</Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content className="xl-tip" side="right" sideOffset={8}>
          {label}
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

export function Shell() {
  const [collapsed, setCollapsed] = useLocalStorage<boolean>("xuanlan:sidebar", false);
  const { user, signOut } = useAuth();
  const location = useLocation();
  const [palette, setPalette] = React.useState(false);
  const [password, setPassword] = React.useState(false);
  const [title, setTitle] = React.useState("");
  const contentRef = React.useRef<HTMLDivElement>(null);

  const current = matchNav(location.pathname);
  const group = navGroupOf(current);

  React.useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPalette((value) => !value);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  React.useEffect(() => {
    contentRef.current?.scrollTo({ top: 0 });
  }, [location.pathname]);

  const mac = /Mac|iPhone|iPad/.test(navigator.platform);
  // 列表页的标题与导航项同名，只在详情页才多出一段
  const detail = title && current && title !== current.label ? title : "";

  return (
    <TitleContext.Provider value={setTitle}>
      <div className={collapsed ? "shell shell--rail" : "shell"}>
        <aside className="sb">
          <Link to="/dashboard" className="sb__brand" aria-label="玄览 首页">
            <Seal size={24} />
            <span className="sb__word">
              <span className="sb__name">玄览</span>
              <span className="sb__latin">XUANLAN</span>
            </span>
          </Link>
          <nav className="sb__nav" aria-label="主导航">
            {NAV.map((section) => {
              const visible = section.items.filter((item) => !item.adminOnly || user?.role === "admin");
              if (visible.length === 0) return null;
              return (
                <div className="sb__group" key={section.title}>
                  <div className="sb__group-title">{section.title}</div>
                  {visible.map((item) => (
                    <SidebarItem key={item.to} to={item.to} label={item.label} icon={item.icon} rail={collapsed} />
                  ))}
                </div>
              );
            })}
          </nav>
          <div className="sb__foot">
            <button
              className="xl-btn xl-btn--ghost xl-btn--icon"
              onClick={() => setCollapsed((value) => !value)}
              aria-label={collapsed ? "展开侧栏" : "收起侧栏"}
              aria-expanded={!collapsed}
            >
              {collapsed ? <ChevronsRight size={16} /> : <ChevronsLeft size={16} />}
            </button>
          </div>
        </aside>

        <div className="main">
          <header className="topbar">
            <div className="crumb">
              {group && (
                <>
                  <span className="crumb__group">{group.title}</span>
                  <span className="crumb__sep">/</span>
                </>
              )}
              {current && <span className={detail ? "crumb__leaf" : "crumb__current"}>{current.label}</span>}
              {detail && current && <span className="crumb__sep">/</span>}
              {detail && (
                <span className="crumb__current" style={{ maxWidth: 420 }}>
                  {detail}
                </span>
              )}
              {!current && <span className="crumb__current">{title || "玄览"}</span>}
            </div>
            <span className="u-grow" />
            <LiveTasks />
            <button className="topbar__search" onClick={() => setPalette(true)}>
              <Search size={13} />
              <span>跳转</span>
              <Kbd>{mac ? "⌘" : "Ctrl"}</Kbd>
              <Kbd>K</Kbd>
            </button>
            <Menu.Root>
              <Menu.Trigger asChild>
                <button className="userbtn" aria-label="账户菜单">
                  <span className="userbtn__avatar">{(user?.username ?? "?").slice(0, 1)}</span>
                  <span>{user?.username}</span>
                  <span className="userbtn__role">{ROLE_LABEL[user?.role ?? ""] ?? user?.role}</span>
                  <ChevronDown size={13} />
                </button>
              </Menu.Trigger>
              <Menu.Portal>
                <Menu.Content className="xl-menu" align="end" sideOffset={6}>
                  <Menu.Label className="xl-menu__label">
                    {user?.username}
                    {user?.role ? ` · ${ROLE_LABEL[user.role] ?? user.role}` : ""}
                  </Menu.Label>
                  <Menu.Separator className="xl-menu__sep" />
                  <Menu.Item className="xl-menu__item" onSelect={() => setPassword(true)}>
                    <KeyRound size={14} /> 修改密码
                  </Menu.Item>
                  <Menu.Separator className="xl-menu__sep" />
                  <Menu.Item className="xl-menu__item xl-menu__item--danger" onSelect={() => void signOut()}>
                    <LogOut size={14} /> 退出登录
                  </Menu.Item>
                </Menu.Content>
              </Menu.Portal>
            </Menu.Root>
          </header>
          <Tooltip.Provider delayDuration={150}>
            <div className="content" ref={contentRef}>
              <Outlet />
            </div>
          </Tooltip.Provider>
        </div>
      </div>

      <CommandPalette open={palette} onOpenChange={setPalette} onPassword={() => setPassword(true)} />
      <ChangePasswordDialog open={password} onOpenChange={setPassword} />
    </TitleContext.Provider>
  );
}
