/** Agent / MCP：内置智能助手（SSE 流式对话，平台工具循环）与外部 MCP 接入说明。 */
import * as React from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Bot, Send, SquarePen, Trash2 } from "lucide-react";

import {
  Button,
  ConfirmDialog,
  CopyButton,
  Empty,
  PageHead,
  Panel,
  PromptDialog,
  StatusDot,
  Table,
  TabNav,
  Tag,
  Textarea,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { errorMessage, http, session } from "../lib/api";
import { fmtRelative } from "../lib/format";
import type { Column } from "../ui";

type TabKey = "chat" | "mcp";

/* ------------------------------------------------------------- 会话与消息 */

interface AgentConv {
  _id: string;
  title: string;
  create_time: string;
  update_time: string;
}

interface AgentMsg {
  role: string;
  content: string;
  name?: string;
  create_time?: string;
}

interface ToolStep {
  name: string;
  description?: string;
  ok?: boolean;
  summary?: string;
}

type SseEvent =
  | { type: "start"; conversation_id: string }
  | { type: "delta"; text: string }
  | { type: "tool"; name: string; description: string; arguments: unknown }
  | { type: "tool_result"; name: string; ok: boolean; summary: string }
  | { type: "done"; conversation_id: string }
  | { type: "error"; message: string };

/** 用户/助手成对展示的一轮 */
interface Bubble {
  role: "user" | "assistant";
  content: string;
  steps: ToolStep[];
  error?: string;
}

function ChatTab() {
  const [convs, setConvs] = React.useState<AgentConv[]>([]);
  const [convId, setConvId] = React.useState("");
  const [bubbles, setBubbles] = React.useState<Bubble[]>([]);
  const [draft, setDraft] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [liveSteps, setLiveSteps] = React.useState<ToolStep[]>([]);
  const [liveText, setLiveText] = React.useState("");
  const [loadError, setLoadError] = React.useState("");
  const [askDelete, setAskDelete] = React.useState<AgentConv | null>(null);
  const [renameTarget, setRenameTarget] = React.useState<AgentConv | null>(null);
  const scrollRef = React.useRef<HTMLDivElement>(null);

  const conversations = useQuery({
    queryKey: ["agent-convs"],
    queryFn: ({ signal }) => http.get<{ items: AgentConv[] }>("/api/agent/conversations/", {}, signal),
    refetchOnWindowFocus: false,
  });

  React.useEffect(() => {
    if (conversations.data) setConvs(conversations.data.items);
  }, [conversations.data]);

  /** 切换会话：拉历史并渲染（tool 消息折进助手气泡的步骤里） */
  React.useEffect(() => {
    if (sending) return;
    if (!convId) {
      setBubbles([]);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const result = await http.get<{ items: AgentMsg[] }>(
          "/api/agent/conversations/messages/",
          { conversation_id: convId },
        );
        if (cancelled) return;
        const next: Bubble[] = [];
        let pendingSteps: ToolStep[] = [];
        let pendingText: string | null = null;
        const flush = () => {
          if (pendingText !== null || pendingSteps.length) {
            next.push({ role: "assistant", content: pendingText ?? "", steps: pendingSteps });
            pendingText = null;
            pendingSteps = [];
          }
        };
        for (const msg of result.items) {
          if (msg.role === "user") {
            flush();
            next.push({ role: "user", content: msg.content, steps: [] });
          } else if (msg.role === "tool") {
            pendingSteps.push({ name: msg.name || "tool" });
          } else if (msg.role === "assistant") {
            if (msg.content) pendingText = msg.content;
          }
        }
        flush();
        setBubbles(next);
      } catch (error) {
        if (!cancelled) setLoadError(errorMessage(error, "会话历史加载失败"));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [convId, sending]);

  React.useEffect(() => {
    const node = scrollRef.current;
    if (node) node.scrollTop = node.scrollHeight;
  }, [bubbles, liveText, liveSteps]);

  function pickConversation(value: string) {
    if (sending) return;
    setConvId(value);
    setLiveText("");
    setLiveSteps([]);
    setLoadError("");
  }

  function newConversation() {
    if (sending) return;
    setConvId("");
    setBubbles([]);
    setLiveText("");
    setLiveSteps([]);
    setLoadError("");
  }

  async function send() {
    const message = draft.trim();
    if (!message || sending) return;
    setDraft("");
    setSending(true);
    setLoadError("");
    setBubbles((prev) => [...prev, { role: "user", content: message, steps: [] }]);
    setLiveText("");
    setLiveSteps([]);

    const pending: ToolStep[] = [];
    let created = convId;
    let text = "";
    let streamError = "";

    try {
      const response = await fetch("/api/agent/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json", Token: session.token() ?? "" },
        body: JSON.stringify({ message, conversation_id: convId || undefined }),
      });
      if (!response.ok || !response.body) throw new Error(`HTTP ${response.status}`);

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let index;
        while ((index = buffer.indexOf("\n\n")) >= 0) {
          const chunk = buffer.slice(0, index);
          buffer = buffer.slice(index + 2);
          if (!chunk.startsWith("data:")) continue;
          let event: SseEvent;
          try {
            event = JSON.parse(chunk.slice(5).trim()) as SseEvent;
          } catch {
            continue;
          }
          if (event.type === "start") {
            created = event.conversation_id;
            if (!convId) setConvId(event.conversation_id);
          } else if (event.type === "tool") {
            pending.push({ name: event.name, description: event.description });
            setLiveSteps([...pending]);
          } else if (event.type === "tool_result") {
            const step = [...pending].reverse().find((one) => one.name === event.name && one.ok === undefined);
            if (step) {
              step.ok = event.ok;
              step.summary = event.summary;
            }
            setLiveSteps([...pending]);
          } else if (event.type === "delta") {
            text += event.text;
            setLiveText(text);
          } else if (event.type === "error") {
            streamError = event.message;
          }
        }
      }
    } catch (error) {
      streamError = errorMessage(error, "对话请求失败");
    }

    setBubbles((prev) => [
      ...prev,
      { role: "assistant", content: text, steps: [...pending], error: streamError || undefined },
    ]);
    setLiveText("");
    setLiveSteps([]);
    setSending(false);
    if (created) void conversations.refetch();
  }

  const remove = React.useCallback(async (conv: AgentConv) => {
    await http.post("/api/agent/conversations/delete/", { conversation_id: conv._id });
    setAskDelete(null);
    if (conv._id === convId) newConversation();
    void conversations.refetch();
  }, [convId, conversations]);

  const rename = React.useCallback(async (conv: AgentConv, title: string) => {
    await http.post("/api/agent/conversations/rename/", { conversation_id: conv._id, title });
    setRenameTarget(null);
    void conversations.refetch();
  }, [conversations]);

  return (
    <div className="agent-layout">
      <div className="agent-side">
        <Button onClick={newConversation} disabled={sending}>
          <SquarePen size={14} /> 新会话
        </Button>
        <div className="agent-side__list" role="list" aria-label="会话列表">
          {convs.length === 0 && <p className="u-dim" style={{ margin: "8px 2px", fontSize: 12 }}>还没有会话</p>}
          {convs.map((conv) => (
            <div
              key={conv._id}
              role="listitem"
              className={`agent-conv${conv._id === convId ? " is-active" : ""}`}
              onClick={() => pickConversation(conv._id)}
            >
              <span className="agent-conv__title">{conv.title}</span>
              <span className="agent-conv__time">{fmtRelative(conv.update_time)}</span>
              {conv._id === convId && !sending && (
                <span className="agent-conv__ops">
                  <button
                    className="scope-chip__x"
                    aria-label="重命名会话"
                    onClick={(event) => {
                      event.stopPropagation();
                      setRenameTarget(conv);
                    }}
                  >
                    <SquarePen size={12} />
                  </button>
                  <button
                    className="scope-chip__x"
                    aria-label="删除会话"
                    onClick={(event) => {
                      event.stopPropagation();
                      setAskDelete(conv);
                    }}
                  >
                    <Trash2 size={12} />
                  </button>
                </span>
              )}
            </div>
          ))}
        </div>
      </div>

      <Panel className="agent-main">
        <div className="agent-main__scroll" ref={scrollRef}>
          {bubbles.length === 0 && !sending && (
            <div className="agent-welcome">
              <Bot size={22} />
              <p>我是玄览智能助手，可以查资产、查任务、下任务、出报告。试试问：</p>
              <ul>
                <li>平台现在有多少站点和任务？</li>
                <li>搜索 example.com 相关的域名</li>
                <li>给 example.com 下一个标准扫描任务</li>
              </ul>
            </div>
          )}
          {bubbles.map((bubble, index) => (
            <div key={index} className={`agent-msg agent-msg--${bubble.role}`}>
              {bubble.steps.map((step, stepIndex) => (
                <details key={stepIndex} className="agent-step">
                  <summary>
                    <StatusDot tone={step.ok === undefined ? "azure" : step.ok ? "jade" : "rose"}>
                      工具 · {step.name}
                    </StatusDot>
                    {step.description && <span className="u-dim">{step.description}</span>}
                  </summary>
                  {step.summary && <pre className="agent-step__summary">{step.summary}</pre>}
                </details>
              ))}
              <div className="agent-msg__body">{bubble.content || (bubble.error ? "—" : "")}</div>
              {bubble.error && <div className="xl-error">{bubble.error}</div>}
            </div>
          ))}
          {sending && (
            <div className="agent-msg agent-msg--assistant">
              {liveSteps.map((step, index) => (
                <details key={index} className="agent-step" open={step.ok === undefined}>
                  <summary>
                    <StatusDot tone={step.ok === undefined ? "azure" : step.ok ? "jade" : "rose"}>
                      工具 · {step.name}
                    </StatusDot>
                    {step.description && <span className="u-dim">{step.description}</span>}
                  </summary>
                  {step.summary && <pre className="agent-step__summary">{step.summary}</pre>}
                </details>
              ))}
              <div className="agent-msg__body">
                {liveText || <span className="u-dim">思考中…</span>}
              </div>
            </div>
          )}
          {loadError && <div className="xl-error">{loadError}</div>}
        </div>
        <div className="agent-input">
          <Textarea
            rows={2}
            value={draft}
            placeholder="问点什么，Enter 发送，Shift+Enter 换行"
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.shiftKey) {
                event.preventDefault();
                void send();
              }
            }}
          />
          <Button variant="primary" loading={sending} disabled={!draft.trim()} onClick={() => void send()}>
            <Send size={14} /> 发送
          </Button>
        </div>
      </Panel>

      <PromptDialog
        open={renameTarget !== null}
        onOpenChange={(open) => !open && setRenameTarget(null)}
        title="重命名会话"
        label="新标题"
        initial={renameTarget?.title ?? ""}
        submitText="保存"
        onSubmit={(value) => renameTarget && rename(renameTarget, value)}
      />
      <ConfirmDialog
        open={askDelete !== null}
        onOpenChange={(open) => !open && setAskDelete(null)}
        title={`删除会话「${askDelete?.title ?? ""}」`}
        danger
        confirmText="删除"
        onConfirm={() => askDelete && void remove(askDelete)}
      >
        会话里的全部消息会一并删除。
      </ConfirmDialog>
    </div>
  );
}

/* ----------------------------------------------------------------- MCP */

interface McpTool {
  name: string;
  description: string;
}

function McpTab() {
  const tools = useQuery({
    queryKey: ["mcp-tools"],
    queryFn: async () => {
      // /api/mcp 返回 JSON-RPC 信封，工具列表在 result.tools
      const body = await http.post<{ result?: { tools?: McpTool[] } }>("/api/mcp", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
      });
      return body.result ?? {};
    },
    refetchOnWindowFocus: false,
  });

  const endpoint = `${window.location.origin}/api/mcp`;

  const columns: Column<McpTool>[] = [
    { key: "name", title: "工具", mono: true, render: (row) => <span className="xl-cell-main">{row.name}</span> },
    { key: "description", title: "说明", wrap: true },
  ];

  const items = tools.data?.tools ?? [];

  return (
    <>
      <Panel title="接入方式">
        <div className="pw-form">
          <p className="u-dim" style={{ margin: 0 }}>
            外部 AI Agent（Claude / Cursor / DeepSeek 等）把下面的端点作为 MCP 服务器（Streamable HTTP，
            JSON-RPC 2.0），鉴权用与 REST 相同的 <code className="u-mono">Token</code> 头（API Key）。
            下发任务、创建计划等破坏性工具对 MCP 侧默认禁用。
          </p>
          <div className="u-row" style={{ gap: 8 }}>
            <span className="u-mono u-truncate">{endpoint}</span>
            <CopyButton value={endpoint} label="复制端点" />
          </div>
          <pre className="agent-step__summary" style={{ whiteSpace: "pre-wrap" }}>
{`curl -X POST ${endpoint} \\
  -H "Token: <API_KEY>" -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`}
          </pre>
          <Tag>协议版本 2025-03-26 · server name xuanlan-mcp</Tag>
        </div>
      </Panel>
      <Panel
        title="可用工具"
        extra={<span className="u-muted">{items.length} 个（破坏性工具已排除）</span>}
      >
        <Table<McpTool>
          columns={columns}
          rows={items}
          rowKey={(row) => row.name}
          loading={tools.isPending}
          error={tools.error ? errorMessage(tools.error, "工具列表加载失败") : null}
          onRetry={() => void tools.refetch()}
          empty={<Empty>工具列表为空</Empty>}
        />
      </Panel>
    </>
  );
}

/* ----------------------------------------------------------------- 页面 */

function AiReadyBanner() {
  const view = useQuery({
    queryKey: ["ai-config"],
    queryFn: ({ signal }) =>
      http.get<{ ready?: boolean; enable?: boolean }>("/api/ai/config", {}, signal),
    refetchOnWindowFocus: false,
  });
  if (view.isLoading || view.data?.ready) return null;
  return (
    <Panel className="mb-3">
      <div className="flex flex-wrap items-center gap-2">
        <span>AI 模型尚未配置或未启用，智能助手与 AI 研判目前不可用。</span>
        <Link className="xl-btn xl-btn--primary xl-btn--sm" to="/settings">
          前往平台设置配置
        </Link>
      </div>
    </Panel>
  );
}

export default function Agent() {
  useShellTitle("Agent / MCP");
  /** 支持 #/agent?tab=mcp 深链接 */
  const [tab, setTab] = React.useState<TabKey>(() => {
    const query = new URLSearchParams(window.location.hash.split("?")[1] ?? "");
    return query.get("tab") === "mcp" ? "mcp" : "chat";
  });

  return (
    <div className="xl-page">
      <PageHead
        title="Agent / MCP"
        sub="内置智能助手可直接操作平台（查资产 / 下任务 / 出报告）；外部 AI Agent 通过 MCP 端点接入同一套工具。"
      />
      <AiReadyBanner />
      <TabNav
        label="Agent 视图"
        items={[
          { key: "chat", label: "智能助手" },
          { key: "mcp", label: "MCP 接入" },
        ]}
        current={tab}
        onPick={(key) => setTab(key as TabKey)}
      />
      {tab === "chat" ? <ChatTab /> : <McpTab />}
    </div>
  );
}
