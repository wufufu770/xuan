/**
 * 命令面板（Ctrl/Cmd + K）：跳转页面与少量全局动作。
 * 纯键盘可操作：↑↓ 选择、回车执行、Esc 关闭。
 */
import * as React from "react";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import { useNavigate } from "react-router-dom";
import { KeyRound, LogOut, Plus, Search, type LucideIcon } from "lucide-react";
import { NAV } from "./nav";
import { useAuth } from "./auth";
import { Kbd } from "../ui";

interface Entry {
  id: string;
  group: string;
  label: string;
  path: string;
  icon: LucideIcon;
  keywords?: string;
  run: () => void;
}

export function CommandPalette({
  open,
  onOpenChange,
  onPassword,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onPassword: () => void;
}) {
  const navigate = useNavigate();
  const { isAdmin, signOut } = useAuth();
  const [query, setQuery] = React.useState("");
  const [active, setActive] = React.useState(0);
  const listRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    if (open) {
      setQuery("");
      setActive(0);
    }
  }, [open]);

  const go = (path: string) => () => {
    onOpenChange(false);
    navigate(path);
  };

  const entries = React.useMemo<Entry[]>(() => {
    const list: Entry[] = [];
    for (const group of NAV) {
      for (const item of group.items) {
        if (item.adminOnly && !isAdmin) continue;
        list.push({ id: item.to, group: group.title, label: item.label, path: item.to, icon: item.icon, keywords: item.keywords, run: go(item.to) });
      }
    }
    list.push({
      id: "action:new-task",
      group: "操作",
      label: "新建任务",
      path: "/tasks?new=1",
      icon: Plus,
      keywords: "new task create",
      run: go("/tasks?new=1"),
    });
    list.push({
      id: "action:password",
      group: "操作",
      label: "修改密码",
      path: "",
      icon: KeyRound,
      keywords: "password",
      run: () => {
        onOpenChange(false);
        onPassword();
      },
    });
    list.push({
      id: "action:logout",
      group: "操作",
      label: "退出登录",
      path: "",
      icon: LogOut,
      keywords: "logout exit",
      run: () => {
        onOpenChange(false);
        void signOut();
      },
    });
    return list;
    // navigate / signOut 引用稳定；open 变化时不需要重建
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAdmin, onOpenChange, onPassword]);

  const needle = query.trim().toLowerCase();
  const hits = needle ? entries.filter((entry) => `${entry.label} ${entry.path} ${entry.keywords ?? ""}`.toLowerCase().includes(needle)) : entries;

  React.useEffect(() => setActive(0), [needle]);
  React.useEffect(() => {
    const node = listRef.current?.querySelector<HTMLElement>("[data-active='true']");
    node?.scrollIntoView({ block: "nearest" });
  }, [active]);

  function onKeyDown(event: React.KeyboardEvent) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive((index) => (hits.length ? (index + 1) % hits.length : 0));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive((index) => (hits.length ? (index - 1 + hits.length) % hits.length : 0));
    } else if (event.key === "Enter") {
      event.preventDefault();
      hits[active]?.run();
    }
  }

  let lastGroup = "";

  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="xl-overlay" />
        <DialogPrimitive.Content className="cmd" aria-describedby={undefined} onKeyDown={onKeyDown}>
          <DialogPrimitive.Title className="u-sr">命令面板</DialogPrimitive.Title>
          <div className="cmd__bar">
            <Search size={16} />
            <DialogPrimitive.Close asChild>
              <button className="xl-btn xl-btn--ghost xl-btn--sm" aria-label="关闭">
                Esc
              </button>
            </DialogPrimitive.Close>
            <input
              ref={(node) => {
                // 面板打开后自动聚焦；Radix 会在挂载后把焦点交给第一个可聚焦元素，这里手动校正
                window.setTimeout(() => node?.focus(), 0);
                  }}
              className="cmd__input"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              onKeyDown={onKeyDown}
              placeholder="搜索页面或操作"
              spellCheck={false}
              autoComplete="off"
            />
          </div>
          <div className="cmd__list" ref={listRef} role="listbox">
            {hits.length === 0 && <div className="cmd__empty">没有匹配「{query.trim()}」的页面或操作</div>}
            {hits.map((entry, index) => {
              const head = entry.group !== lastGroup;
              lastGroup = entry.group;
              return (
                <React.Fragment key={entry.id}>
                  {head && <div className="cmd__group">{entry.group}</div>}
                  <div
                    role="option"
                    aria-selected={index === active}
                    data-active={index === active}
                    className={`cmd__item${index === active ? " is-active" : ""}`}
                    onMouseEnter={() => setActive(index)}
                    onClick={entry.run}
                  >
                    <entry.icon size={15} />
                    <span>{entry.label}</span>
                    {entry.path && <span className="cmd__path">{entry.path}</span>}
                  </div>
                </React.Fragment>
              );
            })}
          </div>
          <div className="cmd__foot">
            <span className="u-row">
              <Kbd>↑</Kbd>
              <Kbd>↓</Kbd> 选择
            </span>
            <span className="u-row">
              <Kbd>↵</Kbd> 打开
            </span>
            <span className="u-row">
              <Kbd>Esc</Kbd> 关闭
            </span>
          </div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
