/** 会话池：数据源登录态托管。支持直贴 token / cookie 串，或开浏览器窗口人工登录后抓取。
 *  风鸟账号入池后会自动同步写回 config.yaml，供旧读取路径过渡使用。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { AppWindow, KeyRound, Plus, RefreshCw, Trash2 } from "lucide-react";

import {
  Button,
  ConfirmDialog,
  Drawer,
  Empty,
  Field,
  Input,
  PageHead,
  Panel,
  Select,
  StatusDot,
  Table,
  Tag,
  Textarea,
  useToast,
  type Column,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { errorMessage, http } from "../lib/api";
import { useAction } from "../lib/query";
import { fmtDate } from "../lib/format";
import type { SessionAccountItem, SessionWindowInfo } from "../lib/types";

/** 与 routes/session_pool.py SOURCE_DOMAINS 对齐 */
const SOURCES: Array<{ key: string; name: string }> = [
  { key: "fengniao", name: "风鸟" },
  { key: "aqc", name: "爱企查" },
  { key: "tyc", name: "天眼查" },
  { key: "kc", name: "快查" },
];

function sourceName(key: string) {
  return SOURCES.find((source) => source.key === key)?.name ?? key;
}

function statusView(status: string) {
  if (status === "ok") return { tone: "jade" as const, label: "有效" };
  if (status === "expired") return { tone: "rose" as const, label: "失效" };
  return { tone: "dim" as const, label: status || "未知" };
}

/** noVNC 由 websockify 进程自己托管，按 ws_port 直连 */
function vncUrl(info: SessionWindowInfo) {
  const host = window.location.hostname;
  return `http://${host}:${info.ws_port}/vnc.html?autoconnect=1&host=${host}&port=${info.ws_port}`;
}

interface SetTokenResult {
  ok: boolean;
  detail?: string;
  config_synced?: boolean;
}

export default function Sessions() {
  useShellTitle("会话池");
  const toast = useToast();
  const { canWrite } = useAuth();

  const [registerOpen, setRegisterOpen] = React.useState(false);
  const [registerForm, setRegisterForm] = React.useState({ source: "fengniao", account: "" });
  const [tokenFor, setTokenFor] = React.useState<SessionAccountItem | null>(null);
  const [tokenDraft, setTokenDraft] = React.useState("");
  const [askDelete, setAskDelete] = React.useState<SessionAccountItem | null>(null);
  const [winSession, setWinSession] = React.useState<{ source: string; account: string; info: SessionWindowInfo } | null>(null);
  const [winError, setWinError] = React.useState("");
  const [winBusy, setWinBusy] = React.useState(false);

  const list = useQuery({
    queryKey: ["session-accounts"],
    queryFn: ({ signal }) =>
      http.get<{ accounts: SessionAccountItem[] }>("/api/session_pool/accounts/", {}, signal),
    refetchOnWindowFocus: false,
  });
  const rows = list.data?.accounts ?? [];

  const register = useAction(async () => {
    return await http.post("/api/session_pool/accounts/", {
      source: registerForm.source,
      account: registerForm.account.trim(),
    });
  }, {
    success: "账号已登记，接下来录入登录态",
    error: "登记失败",
    onSuccess: () => {
      setRegisterOpen(false);
      setRegisterForm({ source: registerForm.source, account: "" });
      void list.refetch();
    },
  });

  const setToken = useAction(async () => {
    if (!tokenFor) return null;
    return await http.post<SetTokenResult>("/api/session_pool/set_token/", {
      source: tokenFor.source,
      account: tokenFor.account,
      token: tokenDraft.trim(),
    });
  }, {
    success: (result) =>
      result?.ok ? "登录态已入池，探活通过" : "已入池，但探活未通过：" + (result?.detail || ""),
    error: "录入失败",
    onSuccess: () => {
      setTokenFor(null);
      setTokenDraft("");
      void list.refetch();
    },
  });

  const probe = useAction(
    (row: SessionAccountItem) =>
      http.post<{ ok: boolean; detail?: string }>("/api/session_pool/probe/", {
        source: row.source,
        account: row.account,
      }),
    {
      success: (result, row) =>
        `${sourceName(row.source)}/${row.account}：${result.ok ? "有效" : "失效（" + (result.detail || "") + "）"}`,
      error: "探活失败",
      onSuccess: () => void list.refetch(),
    },
  );

  const remove = useAction(
    (row: SessionAccountItem) =>
      http.del("/api/session_pool/accounts/", undefined, { source: row.source, account: row.account }),
    {
      success: "账号已移出会话池",
      error: "删除失败",
      onSuccess: () => {
        setAskDelete(null);
        void list.refetch();
      },
    },
  );

  async function openWindow(row: SessionAccountItem) {
    setWinBusy(true);
    setWinError("");
    try {
      const info = await http.post<SessionWindowInfo>("/api/session_pool/window/", {
        source: row.source,
        account: row.account,
      });
      setWinSession({ source: row.source, account: row.account, info });
    } catch (error) {
      setWinError(errorMessage(error, "窗口打开失败"));
    } finally {
      setWinBusy(false);
    }
  }

  async function closeWindowQuietly(source: string, account: string) {
    try {
      await http.post("/api/session_pool/window/close/", { source, account });
    } catch {
      /* 关闭失败不阻塞界面 */
    }
  }

  async function finishWindow() {
    if (!winSession) return;
    setWinBusy(true);
    try {
      const result = await http.post<{ ok: boolean; cookie_names?: string[] }>("/api/session_pool/capture/", {
        source: winSession.source,
        account: winSession.account,
      });
      if (result.ok) {
        toast(`已抓取并探活通过（${(result.cookie_names || []).join(", ")}）`, "ok");
        await closeWindowQuietly(winSession.source, winSession.account);
        setWinSession(null);
        void list.refetch();
      } else {
        toast("已抓取，但探活未通过，请确认已完成登录", "error");
      }
    } catch (error) {
      toast(errorMessage(error, "抓取失败"), "error");
    } finally {
      setWinBusy(false);
    }
  }

  async function cancelWindow() {
    if (winSession) await closeWindowQuietly(winSession.source, winSession.account);
    setWinSession(null);
    setWinError("");
  }

  const columns: Column<SessionAccountItem>[] = [
    {
      key: "source",
      title: "数据源",
      render: (row) => <Tag>{sourceName(row.source)}</Tag>,
    },
    {
      key: "account",
      title: "账号",
      render: (row) => <span className="xl-cell-main">{row.account}</span>,
    },
    {
      key: "status",
      title: "状态",
      render: (row) => {
        const view = statusView(row.status);
        return (
          <span title={row.last_error || undefined}>
            <StatusDot tone={view.tone}>{view.label}</StatusDot>
          </span>
        );
      },
    },
    {
      key: "cookie_names",
      title: "Cookie",
      render: (row) =>
        row.cookie_names?.length ? (
          <span className="u-mono u-dim u-truncate">{row.cookie_names.join(", ")}</span>
        ) : (
          <span className="u-dim">—</span>
        ),
    },
    {
      key: "expires_hint",
      title: "有效期至",
      mono: true,
      render: (row) =>
        row.expires_hint ? (
          <span className={row.expires_hint * 1000 < Date.now() ? "u-dim" : undefined}>
            {fmtDate(new Date(row.expires_hint * 1000).toISOString())}
          </span>
        ) : (
          <span className="u-dim">—</span>
        ),
    },
    {
      key: "last_check_ts",
      title: "最近探活",
      mono: true,
      render: (row) =>
        row.last_check_ts ? (
          <span className="u-dim">{fmtDate(new Date(row.last_check_ts * 1000).toISOString())}</span>
        ) : (
          <span className="u-dim">未检查</span>
        ),
    },
    {
      key: "updated_date",
      title: "更新时间",
      mono: true,
      render: (row) => <span className="u-dim">{fmtDate(row.updated_date)}</span>,
    },
    {
      key: "actions",
      title: "",
      align: "right",
      render: (row) =>
        canWrite ? (
          <span className="u-row" style={{ gap: 6, justifyContent: "flex-end" }}>
            <Button size="sm" loading={probe.loading} onClick={() => probe.run(row)}>
              探活
            </Button>
            <Button
              size="sm"
              onClick={() => {
                setTokenFor(row);
                setTokenDraft("");
              }}
            >
              <KeyRound size={13} /> 录入
            </Button>
            <Button size="sm" loading={winBusy} onClick={() => void openWindow(row)}>
              <AppWindow size={13} /> 窗口
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setAskDelete(row)}>
              <Trash2 size={13} />
            </Button>
          </span>
        ) : undefined,
    },
  ];

  return (
    <div className="xl-page">
      <PageHead
        title="会话池"
        sub="托管企业信息数据源的登录态。风鸟账号入池后自动同步到采集配置；token 过期前请重新录入。"
        actions={
          canWrite ? (
            <>
              <Button icon aria-label="刷新" onClick={() => void list.refetch()}>
                <RefreshCw size={14} />
              </Button>
              <Button variant="primary" onClick={() => setRegisterOpen(true)}>
                <Plus size={14} /> 登记账号
              </Button>
            </>
          ) : undefined
        }
      />

      <Panel>
        <Table<SessionAccountItem>
          columns={columns}
          rows={rows}
          rowKey={(row) => `${row.source}/${row.account}`}
          loading={list.isPending}
          error={list.error ? errorMessage(list.error, "会话池加载失败") : null}
          onRetry={() => void list.refetch()}
          empty={<Empty>还没有账号。先登记一个数据源账号，再录入它的 token 或开窗口人工登录。</Empty>}
        />
      </Panel>

      <Drawer
        open={registerOpen}
        onOpenChange={(open) => !open && setRegisterOpen(false)}
        title="登记账号"
        description="登记后先录入登录态，探活通过即转为有效"
        size="sm"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setRegisterOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={register.loading}
              disabled={!registerForm.account.trim()}
              onClick={() => register.run()}
            >
              登记
            </Button>
          </>
        }
      >
        <div className="pw-form">
          <Field label="数据源">
            <Select
              value={registerForm.source}
              onChange={(event) => setRegisterForm({ ...registerForm, source: event.target.value })}
            >
              {SOURCES.map((source) => (
                <option key={source.key} value={source.key}>
                  {source.name}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="账号标识" required hint="仅用于池内区分，例如 default 或手机号">
            <Input
              value={registerForm.account}
              placeholder="default"
              onChange={(event) => setRegisterForm({ ...registerForm, account: event.target.value })}
            />
          </Field>
        </div>
      </Drawer>

      <Drawer
        open={tokenFor !== null}
        onOpenChange={(open) => !open && setTokenFor(null)}
        title={tokenFor ? `录入登录态 · ${sourceName(tokenFor.source)} / ${tokenFor.account}` : "录入登录态"}
        description="支持纯 token、token=xxx 或整串 cookie"
        size="sm"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setTokenFor(null)}>取消</Button>
            <Button
              variant="primary"
              loading={setToken.loading}
              disabled={!tokenDraft.trim()}
              onClick={() => setToken.run()}
            >
              入池并探活
            </Button>
          </>
        }
      >
        <div className="pw-form">
          <Field label="Token / Cookie" required hint="整串 cookie 直接粘贴即可，分号分隔的键值都会入池">
            <Textarea
              mono
              rows={7}
              value={tokenDraft}
              placeholder="token=eyJhbGciOi… 或 name=value; other=value"
              onChange={(event) => setTokenDraft(event.target.value)}
            />
          </Field>
          <Tag>入池后立即探活；风鸟账号会同步写回采集配置</Tag>
        </div>
      </Drawer>

      <Drawer
        open={winSession !== null || winError !== ""}
        onOpenChange={(open) => {
          if (!open) void cancelWindow();
        }}
        title={winSession ? `窗口登录 · ${sourceName(winSession.source)} / ${winSession.account}` : "窗口登录"}
        description="在窗口里完成登录后点「完成并抓取」"
        size="xl"
        footer={
          winSession ? (
            <>
              <span className="u-grow" />
              <Button onClick={() => void cancelWindow()}>取消</Button>
              <Button variant="primary" loading={winBusy} onClick={() => void finishWindow()}>
                完成并抓取
              </Button>
            </>
          ) : undefined
        }
      >
        {winError ? (
          <div className="xl-error">{winError}</div>
        ) : winSession ? (
          <iframe
            title="会话登录窗口"
            src={vncUrl(winSession.info)}
            className="session-frame"
            allow="clipboard-read; clipboard-write"
          />
        ) : null}
      </Drawer>

      <ConfirmDialog
        open={askDelete !== null}
        onOpenChange={(open) => !open && setAskDelete(null)}
        title={askDelete ? `移出 ${sourceName(askDelete.source)} / ${askDelete.account}` : "移出账号"}
        danger
        confirmText="移出"
        loading={remove.loading}
        onConfirm={() => askDelete && remove.run(askDelete)}
      >
        只移出池内记录，浏览器 profile 保留在磁盘上。
      </ConfirmDialog>
    </div>
  );
}
