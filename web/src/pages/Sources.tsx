/** 数据源与凭证：空间测绘 / 被动收集 / 情报平台的接入凭证，以及 AI 研判供应商。
 *  敏感值接口返回掩码，编辑时留空表示保持原值。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { FlaskConical, KeyRound, Plus, RefreshCw, Trash2 } from "lucide-react";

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
  Switch,
  Table,
  TabNav,
  Tag,
  useToast,
  type Column,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { errorMessage, http } from "../lib/api";
import { useAction, useInvalidate } from "../lib/query";
import type { AIConfigView, AIProvider, IntegrationView, VendorItem } from "../lib/types";

type TabKey = "vendors" | "ai";

/* ================================================================ 数据源 */

function VendorCard({ item, canWrite }: { item: VendorItem; canWrite: boolean }) {
  const invalidate = useInvalidate();
  const toast = useToast();
  const [editOpen, setEditOpen] = React.useState(false);
  const [draft, setDraft] = React.useState<Record<string, string>>({});
  const [enableDraft, setEnableDraft] = React.useState(Boolean(item.enabled));
  const [askClear, setAskClear] = React.useState(false);
  const [testing, setTesting] = React.useState(false);

  const save = useAction(async () => {
    const fields = Object.fromEntries(
      Object.entries(draft).filter(([, value]) => value.trim() !== ""),
    );
    const payload: Record<string, unknown> = { vendor: item.vendor, fields };
    if (item.enabled !== undefined) payload.enable = enableDraft;
    return await http.post("/api/integration/", payload);
  }, {
    success: "已保存，Web 端即时生效，扫描端任务启动时读取",
    error: "保存失败",
    onSuccess: () => {
      setEditOpen(false);
      void invalidate();
    },
  });

  const clear = useAction(
    () => http.post("/api/integration/", { vendor: item.vendor, clear: true }),
    {
      success: "凭证已清除",
      error: "清除失败",
      onSuccess: () => {
        setAskClear(false);
        void invalidate();
      },
    },
  );

  const toggleEnable = useAction(
    (enable: boolean) => http.post("/api/integration/", { vendor: item.vendor, enable }),
    {
      success: (_r, enable) => (enable ? "已启用被动收集" : "已停用被动收集"),
      error: "切换失败",
      onSuccess: () => void invalidate(),
    },
  );

  async function test() {
    setTesting(true);
    try {
      const result = await http.post<{ ok: boolean; message?: string }>("/api/integration/test/", {
        vendor: item.vendor,
      });
      toast(result.ok ? `${item.name}：${result.message || "连接正常"}` : `${item.name}：${result.message || "测试失败"}`, result.ok ? "ok" : "error");
    } catch (error) {
      toast(errorMessage(error, `${item.name} 测试失败`), "error");
    } finally {
      setTesting(false);
    }
  }

  function openEdit() {
    setDraft({});
    setEnableDraft(Boolean(item.enabled));
    setEditOpen(true);
  }

  return (
    <div className="src-card">
      <div className="scope-card__head">
        <StatusDot tone={item.configured ? "jade" : "dim"}>
          {item.configured ? "已配置" : "未配置"}
        </StatusDot>
        <span className="scope-card__name">{item.name}</span>
        {item.enabled !== undefined && canWrite && (
          <span className="u-grow" style={{ display: "flex", justifyContent: "flex-end" }}>
            <Switch
              checked={item.enabled}
              disabled={toggleEnable.loading}
              onCheckedChange={(checked) => toggleEnable.run(checked)}
              aria-label={`启用或停用 ${item.name} 被动收集`}
            />
          </span>
        )}
      </div>
      <p className="src-card__hint">{item.hint}</p>
      <div className="src-card__fields">
        {item.field_defs.map((def) => (
          <div key={def.key} className="src-card__field">
            <span className="scope-card__label">{def.label}</span>
            <span className="u-mono u-truncate">{item.values[def.key] || "—"}</span>
          </div>
        ))}
        {item.enabled !== undefined && (
          <div className="src-card__field">
            <span className="scope-card__label">被动收集</span>
            <span>{item.enabled ? "已启用" : "已停用"}</span>
          </div>
        )}
      </div>
      {canWrite && (
        <div className="src-card__actions">
          <Button size="sm" onClick={openEdit}>
            {item.configured ? "修改" : "配置"}
          </Button>
          {item.testable && (
            <Button size="sm" loading={testing} onClick={() => void test()}>
              测试
            </Button>
          )}
          {item.configured && (
            <Button size="sm" variant="ghost" onClick={() => setAskClear(true)}>
              <Trash2 size={13} /> 清除
            </Button>
          )}
        </div>
      )}

      <Drawer
        open={editOpen}
        onOpenChange={(open) => !open && setEditOpen(false)}
        title={`配置 ${item.name}`}
        description="敏感值留空表示保持已保存的原值"
        size="sm"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setEditOpen(false)}>取消</Button>
            <Button variant="primary" loading={save.loading} onClick={() => save.run()}>
              保存
            </Button>
          </>
        }
      >
        <div className="pw-form">
          {item.field_defs.map((def) => (
            <Field
              key={def.key}
              label={def.label}
              hint={item.values[def.key] ? `当前：${item.values[def.key]}` : undefined}
            >
              <Input
                type={item.values[def.key] && item.values[def.key].includes("****") ? "password" : "text"}
                value={draft[def.key] ?? ""}
                autoComplete="off"
                placeholder={item.values[def.key] || "未配置"}
                onChange={(event) => setDraft({ ...draft, [def.key]: event.target.value })}
              />
            </Field>
          ))}
          {item.enabled !== undefined && (
            <div className="sw-item">
              <span>
                被动收集
                <span className="sw-item__hint">{item.enable_hint}</span>
              </span>
              <Switch checked={enableDraft} onCheckedChange={setEnableDraft} />
            </div>
          )}
          <Tag>保存后 Web 端即时生效；扫描 Worker 在下一个任务启动时读取新配置</Tag>
        </div>
      </Drawer>

      <ConfirmDialog
        open={askClear}
        onOpenChange={(open) => !open && setAskClear(false)}
        title={`清除 ${item.name} 的凭证`}
        danger
        confirmText="清除"
        loading={clear.loading}
        onConfirm={() => clear.run()}
      >
        清除后该数据源不再参与被动收集，任务里对应的插件会自动跳过。
      </ConfirmDialog>
    </div>
  );
}

function VendorsTab() {
  const view = useQuery({
    queryKey: ["integration"],
    queryFn: ({ signal }) => http.get<IntegrationView>("/api/integration/", {}, signal),
    refetchOnWindowFocus: false,
  });
  const { canWrite } = useAuth();

  if (view.isPending) return <Panel><Empty>正在读取数据源配置…</Empty></Panel>;
  if (view.error) {
    return (
      <Panel>
        <Empty>数据源配置加载失败：{errorMessage(view.error, "网络错误")}</Empty>
      </Panel>
    );
  }
  const data = view.data;

  return (
    <>
      {data?.groups.map((group) => (
        <Panel key={group.group} title={group.name} extra={<span className="u-muted">{group.items.length} 个数据源</span>}>
          <div className="src-grid">
            {group.items.map((item) => (
              <VendorCard key={item.vendor} item={item} canWrite={canWrite} />
            ))}
          </div>
        </Panel>
      ))}
      <Panel title="免密来源" extra={<span className="u-muted">无需凭证，在任务策略里选择启用</span>}>
        <div className="scope-card__chips">
          {data?.keyless_sources.map((source) => (
            <Tag key={source.vendor}>{source.name}</Tag>
          ))}
        </div>
      </Panel>
    </>
  );
}

/* ============================================================== AI 研判 */

const FORMAT_OPTIONS = [
  { value: "openai", label: "OpenAI 兼容" },
  { value: "anthropic", label: "Anthropic" },
];

function AIProviderDrawer({
  open,
  onOpenChange,
  editing,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing: AIProvider | null;
  onSaved: () => void;
}) {
  const [form, setForm] = React.useState({ name: "", format: "openai", base_url: "", api_key: "", model: "" });
  const [models, setModels] = React.useState<string[]>([]);
  const [fetching, setFetching] = React.useState(false);
  const toast = useToast();

  React.useEffect(() => {
    if (open) {
      setForm({
        name: editing?.name ?? "",
        format: editing?.format ?? "openai",
        base_url: editing?.base_url ?? "",
        api_key: "",
        model: editing?.model ?? "",
      });
      setModels([]);
    }
  }, [open, editing]);

  async function fetchModels() {
    setFetching(true);
    try {
      const payload: Record<string, string> = editing?.id
        ? { id: editing.id, ...(form.api_key ? { api_key: form.api_key } : {}) }
        : { format: form.format, base_url: form.base_url, api_key: form.api_key };
      const result = await http.post<{ ok: boolean; models?: string[]; message?: string }>("/api/ai/models", payload);
      if (result.ok && result.models?.length) {
        setModels(result.models);
        toast(`获取到 ${result.models.length} 个模型`, "ok");
      } else {
        toast(result.message || "未获取到模型列表", "error");
      }
    } catch (error) {
      toast(errorMessage(error, "获取模型失败"), "error");
    } finally {
      setFetching(false);
    }
  }

  const save = useAction(async () => {
    const payload: Record<string, string> = {
      format: form.format,
      base_url: form.base_url.trim(),
      model: form.model.trim(),
    };
    if (form.name.trim()) payload.name = form.name.trim();
    if (form.api_key.trim()) payload.api_key = form.api_key.trim();
    if (editing?.id) payload.id = editing.id;
    return await http.post("/api/ai/config", payload);
  }, {
    success: editing ? "供应商已更新，并设为启用" : "供应商已添加，并设为启用",
    error: "保存失败",
    onSuccess: () => {
      onOpenChange(false);
      onSaved();
    },
  });

  return (
    <Drawer
      open={open}
      onOpenChange={(open) => !open && onOpenChange(open)}
      title={editing ? `编辑 ${editing.name || "供应商"}` : "新增 AI 供应商"}
      description="OpenAI 兼容格式适用于大多数自建与聚合网关"
      size="sm"
      footer={
        <>
          <span className="u-grow" />
          <Button onClick={() => onOpenChange(false)}>取消</Button>
          <Button
            variant="primary"
            loading={save.loading}
            disabled={!form.base_url.trim() || !form.model.trim()}
            onClick={() => save.run()}
          >
            保存
          </Button>
        </>
      }
    >
      <div className="pw-form">
        <Field label="名称">
          <Input
            value={form.name}
            placeholder={form.format === "anthropic" ? "Anthropic" : "OpenAI 兼容"}
            onChange={(event) => setForm({ ...form, name: event.target.value })}
          />
        </Field>
        <Field label="接口格式">
          <Select value={form.format} onChange={(event) => setForm({ ...form, format: event.target.value })}>
            {FORMAT_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="接口地址" required hint="例如 https://api.openai.com/v1">
          <Input
            mono
            value={form.base_url}
            placeholder="https://…/v1"
            onChange={(event) => setForm({ ...form, base_url: event.target.value })}
          />
        </Field>
        <Field
          label="API Key"
          hint={editing?.api_key_masked ? `当前：${editing.api_key_masked}，留空保持` : undefined}
        >
          <Input
            type="password"
            autoComplete="off"
            value={form.api_key}
            placeholder={editing?.api_key_masked || "必填"}
            onChange={(event) => setForm({ ...form, api_key: event.target.value })}
          />
        </Field>
        <Field label="模型" required>
          <div className="u-row" style={{ gap: 8 }}>
            <Input
              mono
              value={form.model}
              placeholder="模型名称"
              onChange={(event) => setForm({ ...form, model: event.target.value })}
            />
            <Button
              loading={fetching}
              disabled={editing ? false : !form.base_url.trim() || !form.api_key.trim()}
              onClick={() => void fetchModels()}
            >
              获取模型
            </Button>
          </div>
        </Field>
        {models.length > 0 && (
          <Field label="从列表选择">
            <Select value="" onChange={(event) => event.target.value && setForm({ ...form, model: event.target.value })}>
              <option value="">
                共 {models.length} 个模型，选择后填入上方
              </option>
              {models.map((model) => (
                <option key={model} value={model}>
                  {model}
                </option>
              ))}
            </Select>
          </Field>
        )}
      </div>
    </Drawer>
  );
}

/** AI 供应商接入（也在设置中心页复用） */
export function AITab() {
  const invalidate = useInvalidate();
  const toast = useToast();
  const { canWrite } = useAuth();
  const [drawerOpen, setDrawerOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<AIProvider | null>(null);
  const [askDelete, setAskDelete] = React.useState<AIProvider | null>(null);

  const view = useQuery({
    queryKey: ["ai-config"],
    queryFn: ({ signal }) => http.get<AIConfigView>("/api/ai/config", {}, signal),
    refetchOnWindowFocus: false,
  });
  const refresh = React.useCallback(() => void invalidate(), [invalidate]);

  const activate = useAction(
    (provider: AIProvider) => http.post("/api/ai/activate", { id: provider.id }),
    {
      success: (_r, provider) => `已启用 ${provider.name || provider.id}`,
      error: "切换失败",
      onSuccess: refresh,
    },
  );

  const remove = useAction(
    (provider: AIProvider) => http.post("/api/ai/delete", { id: provider.id }),
    {
      success: "供应商已删除",
      error: "删除失败",
      onSuccess: () => {
        setAskDelete(null);
        refresh();
      },
    },
  );

  async function test(provider: AIProvider) {
    try {
      const result = await http.post<{ ok: boolean; message?: string }>("/api/ai/test", { id: provider.id });
      toast(result.ok ? `连接正常：${result.message || provider.model}` : result.message || "连接失败", result.ok ? "ok" : "error");
    } catch (error) {
      toast(errorMessage(error, "测试失败"), "error");
    }
  }

  const columns: Column<AIProvider>[] = [
    {
      key: "name",
      title: "供应商",
      render: (row) => (
        <span className="xl-cell-main">
          {row.id === view.data?.active_id ? (
            <StatusDot tone="azure">{row.name || row.id}</StatusDot>
          ) : (
            row.name || row.id
          )}
        </span>
      ),
    },
    {
      key: "format",
      title: "格式",
      render: (row) => <Tag>{row.format === "anthropic" ? "Anthropic" : "OpenAI 兼容"}</Tag>,
    },
    { key: "base_url", title: "接口地址", mono: true, render: (row) => <span className="u-truncate">{row.base_url}</span> },
    { key: "model", title: "模型", mono: true },
    {
      key: "api_key_masked",
      title: "Key",
      mono: true,
      render: (row) => <span className="u-dim">{row.api_key_masked || "未配置"}</span>,
    },
    {
      key: "actions",
      title: "",
      align: "right",
      render: (row) =>
        canWrite ? (
          <span className="u-row" style={{ gap: 6, justifyContent: "flex-end" }}>
            {row.id !== view.data?.active_id && (
              <Button size="sm" loading={activate.loading} onClick={() => activate.run(row)}>
                启用
              </Button>
            )}
            <Button size="sm" onClick={() => void test(row)}>
              测试
            </Button>
            <Button
              size="sm"
              onClick={() => {
                setEditing(row);
                setDrawerOpen(true);
              }}
            >
              编辑
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setAskDelete(row)}>
              <Trash2 size={13} />
            </Button>
          </span>
        ) : undefined,
    },
  ];

  const providers = view.data?.providers ?? [];

  return (
    <>
      <Panel
        title="AI 资产研判"
        extra={view.data?.ready ? <StatusDot tone="jade">就绪</StatusDot> : <StatusDot tone="dim">未就绪</StatusDot>}
      >
        <Table<AIProvider>
          columns={columns}
          rows={providers}
          rowKey={(row) => row.id}
          loading={view.isPending}
          error={view.error ? errorMessage(view.error, "加载失败") : null}
          onRetry={refresh}
          empty={
            <Empty>
              还没有供应商。添加一个 OpenAI 兼容接口后，任务里的「AI 资产研判」阶段即可对站点自动分级。
            </Empty>
          }
        />
        {canWrite && (
          <div className="table-foot">
            <Button
              onClick={() => {
                setEditing(null);
                setDrawerOpen(true);
              }}
            >
              <Plus size={14} /> 新增供应商
            </Button>
            <span className="u-grow" />
            <span className="u-muted">保存或切换供应商会写入 config.yaml，研判任务下发时读取</span>
          </div>
        )}
      </Panel>

      <AIProviderDrawer
        open={drawerOpen}
        onOpenChange={setDrawerOpen}
        editing={editing}
        onSaved={refresh}
      />

      <ConfirmDialog
        open={askDelete !== null}
        onOpenChange={(open) => !open && setAskDelete(null)}
        title={`删除供应商 ${askDelete?.name || askDelete?.id || ""}`}
        danger
        confirmText="删除"
        loading={remove.loading}
        onConfirm={() => askDelete && remove.run(askDelete)}
      >
        删除后若它是启用中的供应商，会自动切换到列表里的第一个。
      </ConfirmDialog>
    </>
  );
}

/* ================================================================== 页面 */

export default function Sources() {
  useShellTitle("数据源与凭证");
  const invalidate = useInvalidate();
  const [tab, setTab] = React.useState<TabKey>("vendors");

  function refresh() {
    void invalidate();
  }

  return (
    <div className="xl-page">
      <PageHead
        title="数据源与凭证"
        sub="空间测绘、被动收集与情报平台的接入凭证，以及 AI 研判供应商。敏感值只显示掩码。"
        actions={
          <Button icon aria-label="刷新" onClick={refresh}>
            <RefreshCw size={14} />
          </Button>
        }
      />
      <TabNav
        label="数据源视图"
        items={[
          { key: "vendors", label: "数据源接入" },
          { key: "ai", label: "AI 研判" },
        ]}
        current={tab}
        onPick={(key) => setTab(key as TabKey)}
      />
      {tab === "vendors" ? <VendorsTab /> : <AITab />}
      <div className="u-row u-dim" style={{ gap: 6, marginTop: 14, fontSize: 12 }}>
        <KeyRound size={13} /> 凭证保存在服务端 config.yaml；<FlaskConical size={13} /> 免密来源在任务策略里勾选启用。
      </div>
    </div>
  );
}
