/** 任务策略：列表、编辑（开关 + 执行预览）、YAML 导入导出、克隆、删除。 */
import * as React from "react";
import { Copy, Download, Pencil, Plus, Trash2, Upload } from "lucide-react";
import {
  Button,
  ConfirmDialog,
  Drawer,
  Empty,
  Field,
  Input,
  PageHead,
  PromptDialog,
  Select,
  SwitchGroup,
  SwitchRow,
  Table,
  Tag,
  Textarea,
  useToast,
  type Column,
} from "../ui";
import { StagePreview } from "../app/StagePreview";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { errorMessage, http } from "../lib/api";
import { safeFilename, saveText } from "../lib/download";
import { fmtDate } from "../lib/format";
import { normalizePolicy, policyStageStates, policySummary, validExcludePorts, validPortList } from "../lib/policy";
import { useAction, useInvalidate, useList } from "../lib/query";
import {
  DOMAIN_BRUTE_TYPES,
  PORT_SCAN_TYPES,
  type PolicyData,
  type PolicyDomainConfig,
  type PolicyIpConfig,
  type PolicyItem,
  type PolicySiteConfig,
  type ScopeItem,
} from "../lib/types";

interface Draft {
  name: string;
  desc: string;
  policy: PolicyData;
}

function draftOf(item?: PolicyItem): Draft {
  return { name: item?.name ?? "", desc: item?.desc ?? "", policy: normalizePolicy(item?.policy) };
}

const DOMAIN_SWITCHES: Array<{ key: keyof PolicyDomainConfig; label: string }> = [
  { key: "alt_dns", label: "DNS 智能生成" },
  { key: "arl_search", label: "ARL 历史查询" },
  { key: "dns_query_plugin", label: "被动收集" },
  { key: "wayback_backtrack", label: "Wayback 历史回溯" },
  { key: "bing_deep", label: "Bing 深度搜索" },
  { key: "findvhost", label: "Host 碰撞" },
  { key: "shadow_asset", label: "影子资产识别" },
];

const IP_SWITCHES: Array<{ key: keyof PolicyIpConfig; label: string }> = [
  { key: "service_detection", label: "服务识别" },
  { key: "os_detection", label: "操作系统识别" },
  { key: "ssl_cert", label: "SSL 证书获取" },
  { key: "skip_scan_cdn_ip", label: "跳过 CDN IP" },
];

const SITE_SWITCHES: Array<{ key: keyof PolicySiteConfig; label: string }> = [
  { key: "site_capture", label: "站点截图" },
  { key: "site_spider", label: "站点爬虫" },
  { key: "search_engines", label: "搜索引擎调用" },
  { key: "web_info_hunter", label: "WIH 调用" },
  { key: "js_deep", label: "JS 深度分析" },
  { key: "framework_probe", label: "框架驱动探测" },
  { key: "ai_judge", label: "AI 资产研判" },
];

/** 策略编辑抽屉。item 为空时是新建。 */
function PolicyEditor({ open, onOpenChange, item }: { open: boolean; onOpenChange: (open: boolean) => void; item?: PolicyItem }) {
  const { canWrite } = useAuth();
  const invalidate = useInvalidate();
  const [draft, setDraft] = React.useState<Draft>(draftOf);
  const [error, setError] = React.useState("");
  const scopes = useList<ScopeItem>("/api/asset_scope/", { page: 1, size: 100, filter: {} }, { enabled: open });

  React.useEffect(() => {
    if (open) {
      setDraft(draftOf(item));
      setError("");
    }
  }, [open, item]);

  function patchDomain(key: keyof PolicyDomainConfig, value: PolicyDomainConfig[keyof PolicyDomainConfig]) {
    setDraft((prev) => ({ ...prev, policy: { ...prev.policy, domain_config: { ...prev.policy.domain_config, [key]: value } } }));
  }
  function patchIp(key: keyof PolicyIpConfig, value: PolicyIpConfig[keyof PolicyIpConfig]) {
    setDraft((prev) => ({ ...prev, policy: { ...prev.policy, ip_config: { ...prev.policy.ip_config, [key]: value } } }));
  }
  function patchSite(key: keyof PolicySiteConfig, value: PolicySiteConfig[keyof PolicySiteConfig]) {
    setDraft((prev) => ({ ...prev, policy: { ...prev.policy, site_config: { ...prev.policy.site_config, [key]: value } } }));
  }

  const save = useAction(
    () =>
      item
        ? http.post("/api/policy/edit/", { policy_id: item._id, policy_data: { name: draft.name.trim(), desc: draft.desc.trim(), policy: draft.policy } })
        : http.post("/api/policy/add/", { name: draft.name.trim(), desc: draft.desc.trim(), policy: draft.policy }),
    {
      success: item ? "策略已保存" : "策略已创建",
      error: "保存失败",
      onSuccess: () => {
        void invalidate("/api/policy/");
        onOpenChange(false);
      },
    },
  );

  function submit(event: React.FormEvent) {
    event.preventDefault();
    if (save.loading) return;
    const ip = draft.policy.ip_config;
    if (!draft.name.trim()) return setError("请填写策略名称");
    if (ip.port_scan && ip.port_scan_type === "custom" && !validPortList(ip.port_custom)) {
      return setError("自定义端口格式应为 80,443,1000-2000");
    }
    if (!validExcludePorts(ip.exclude_ports)) {
      return setError("排除端口格式应为 22,80,1000-2000，每段在 0 到 65535 之间");
    }
    setError("");
    save.run().catch(() => undefined);
  }

  const domain = draft.policy.domain_config;
  const ip = draft.policy.ip_config;
  const site = draft.policy.site_config;

  return (
    <Drawer
      open={open}
      onOpenChange={onOpenChange}
      title={item ? "编辑策略" : "新建策略"}
      description={item ? item.name : undefined}
      size="xl"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button variant="primary" type="submit" form="policy-form" loading={save.loading} disabled={!canWrite}>
            保存
          </Button>
        </>
      }
    >
      <form id="policy-form" className="tc" onSubmit={submit} noValidate>
        <div className="tc__form">
          <Field label="策略名称" required error={error || undefined}>
            <Input value={draft.name} onChange={(event) => setDraft((prev) => ({ ...prev, name: event.target.value }))} maxLength={80} autoFocus />
          </Field>
          <Field label="说明">
            <Input
              value={draft.desc}
              onChange={(event) => setDraft((prev) => ({ ...prev, desc: event.target.value }))}
              placeholder="这个策略适合什么场景，一句话即可"
              maxLength={200}
            />
          </Field>

          <SwitchGroup title="域名发现">
            <SwitchRow label="域名爆破" checked={domain.domain_brute} onCheckedChange={(checked) => patchDomain("domain_brute", checked)} />
            {domain.domain_brute && (
              <label className="sw-item sw-item--select">
                <span>爆破字典</span>
                <Select small auto value={domain.domain_brute_type} onChange={(event) => patchDomain("domain_brute_type", event.target.value)}>
                  {DOMAIN_BRUTE_TYPES.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </Select>
              </label>
            )}
            {DOMAIN_SWITCHES.map((row) => (
              <SwitchRow key={row.key} label={row.label} checked={Boolean(domain[row.key])} onCheckedChange={(checked) => patchDomain(row.key, checked)} />
            ))}
          </SwitchGroup>

          <SwitchGroup title="端口与证书">
            <SwitchRow label="端口扫描" checked={ip.port_scan} onCheckedChange={(checked) => patchIp("port_scan", checked)} />
            {ip.port_scan && (
              <>
                <label className="sw-item sw-item--select">
                  <span>端口范围</span>
                  <Select small auto value={ip.port_scan_type} onChange={(event) => patchIp("port_scan_type", event.target.value)}>
                    {PORT_SCAN_TYPES.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </Select>
                </label>
                {ip.port_scan_type === "custom" && (
                  <label className="sw-item sw-item--select">
                    <span>自定义端口</span>
                    <Input small auto mono value={ip.port_custom} onChange={(event) => patchIp("port_custom", event.target.value)} placeholder="80,443,8080-8090" />
                  </label>
                )}
              </>
            )}
            {IP_SWITCHES.map((row) => (
              <SwitchRow key={row.key} label={row.label} checked={Boolean(ip[row.key])} onCheckedChange={(checked) => patchIp(row.key, checked)} />
            ))}
          </SwitchGroup>

          <details className="adv">
            <summary>端口扫描参数</summary>
            <div className="form-grid" style={{ marginTop: 10 }}>
              <Field label="主机超时">
                <Select
                  value={ip.host_timeout_type}
                  onChange={(event) => patchIp("host_timeout_type", event.target.value)}
                  disabled={!ip.port_scan}
                >
                  <option value="default">默认</option>
                  <option value="custom">自定义</option>
                </Select>
              </Field>
              <Field label="超时（秒）" hint="仅「自定义」时生效">
                <Input
                  type="number"
                  mono
                  value={ip.host_timeout}
                  min={1}
                  disabled={!ip.port_scan || ip.host_timeout_type !== "custom"}
                  onChange={(event) => patchIp("host_timeout", Math.max(1, Math.trunc(Number(event.target.value) || 0)))}
                />
              </Field>
              <Field label="端口并发">
                <Input
                  type="number"
                  mono
                  value={ip.port_parallelism}
                  min={1}
                  disabled={!ip.port_scan}
                  onChange={(event) => patchIp("port_parallelism", Math.max(1, Math.trunc(Number(event.target.value) || 0)))}
                />
              </Field>
              <Field label="最小速率">
                <Input
                  type="number"
                  mono
                  value={ip.port_min_rate}
                  min={1}
                  disabled={!ip.port_scan}
                  onChange={(event) => patchIp("port_min_rate", Math.max(1, Math.trunc(Number(event.target.value) || 0)))}
                />
              </Field>
              <Field label="排除端口" hint="逗号分隔，支持区间" className="span-2">
                <Input mono value={ip.exclude_ports} disabled={!ip.port_scan} placeholder="22,80,1000-2000" onChange={(event) => patchIp("exclude_ports", event.target.value)} />
              </Field>
            </div>
          </details>

          <SwitchGroup title="站点">
            <SwitchRow label="站点发现与识别" checked={site.site_identify} onCheckedChange={(checked) => patchSite("site_identify", checked)} />
            {SITE_SWITCHES.map((row) => (
              <SwitchRow key={row.key} label={row.label} checked={Boolean(site[row.key])} onCheckedChange={(checked) => patchSite(row.key, checked)} />
            ))}
          </SwitchGroup>

          <SwitchGroup title="其他">
            <SwitchRow label="目录扫描" checked={draft.policy.file_leak} onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, policy: { ...prev.policy, file_leak: checked } }))} />
            <SwitchRow
              label="服务协议识别"
              checked={draft.policy.npoc_service_detection}
              onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, policy: { ...prev.policy, npoc_service_detection: checked } }))}
            />
            <SwitchRow
              label="POC 扫描（nuclei）"
              hint="任务收尾阶段用 POC 库中启用着的模板对发现的站点做漏洞验证"
              checked={draft.policy.poc_scan}
              onCheckedChange={(checked) => setDraft((prev) => ({ ...prev, policy: { ...prev.policy, poc_scan: checked } }))}
            />
          </SwitchGroup>

          <Field
            label="绑定资产分组"
            hint="绑定后，按这个策略下发的任务，目标必须落在分组范围内；任务完成后结果自动同步进分组。"
          >
            <Select
              value={draft.policy.scope_config.scope_id}
              onChange={(event) =>
                setDraft((prev) => ({ ...prev, policy: { ...prev.policy, scope_config: { scope_id: event.target.value } } }))
              }
            >
              <option value="">不绑定</option>
              {scopes.items.map((scope) => (
                <option key={scope._id} value={scope._id}>
                  {scope.name}
                </option>
              ))}
            </Select>
          </Field>
        </div>

        <aside className="tc__side">
          <StagePreview states={policyStageStates(draft.policy)} />
        </aside>
      </form>
    </Drawer>
  );
}

/** 从 YAML 导入：总是新建一个策略 */
function ImportDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const invalidate = useInvalidate();
  const [name, setName] = React.useState("");
  const [yaml, setYaml] = React.useState("");
  React.useEffect(() => {
    if (open) {
      setName("");
      setYaml("");
    }
  }, [open]);

  const run = useAction(() => http.post("/api/policy_yaml/yaml_import/", { name: name.trim(), yaml }), {
    success: "策略已导入",
    error: "导入失败",
    onSuccess: () => {
      void invalidate("/api/policy/");
      onOpenChange(false);
    },
  });

  return (
    <Drawer
      open={open}
      onOpenChange={onOpenChange}
      title="从 YAML 导入策略"
      description="导入会新建一个策略，不会覆盖已有的"
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button variant="primary" loading={run.loading} disabled={!name.trim() || !yaml.trim()} onClick={() => run.run().catch(() => undefined)}>
            导入
          </Button>
        </>
      }
    >
      <div className="tc__form">
        <Field label="策略名称" required>
          <Input value={name} onChange={(event) => setName(event.target.value)} maxLength={80} autoFocus />
        </Field>
        <Field label="YAML" required hint="顶层需要有 policy 节点；可以先在列表里导出一份作为模板">
          <Textarea mono rows={16} value={yaml} onChange={(event) => setYaml(event.target.value)} placeholder={"name: 示例\ndesc: ''\npolicy:\n  domain_config:\n    domain_brute: true\n  ip_config:\n    port_scan: true\n    port_scan_type: test\n  site_config: {}\n  file_leak: false\n  npoc_service_detection: false\n  scope_config:\n    scope_id: ''"} spellCheck={false} />
        </Field>
      </div>
    </Drawer>
  );
}

export default function Policies() {
  useShellTitle("任务策略");
  const { canWrite } = useAuth();
  const toast = useToast();
  const invalidate = useInvalidate();
  const [editor, setEditor] = React.useState<{ open: boolean; item?: PolicyItem }>({ open: false });
  const [importOpen, setImportOpen] = React.useState(false);
  const [clone, setClone] = React.useState<PolicyItem | null>(null);
  const [del, setDel] = React.useState<PolicyItem | null>(null);

  const list = useList<PolicyItem>("/api/policy/", { page: 1, size: 100, filter: {} });
  const scopes = useList<ScopeItem>("/api/asset_scope/", { page: 1, size: 100, filter: {} });
  const scopeName = new Map(scopes.items.map((scope) => [scope._id, scope.name]));

  const remove = useAction((item: PolicyItem) => http.post("/api/policy/delete/", { policy_id: [item._id] }), {
    success: "策略已删除",
    error: "删除失败",
    onSuccess: () => {
      setDel(null);
      void invalidate("/api/policy/");
    },
  });

  async function exportYaml(item: PolicyItem) {
    try {
      const data = await http.get<{ yaml: string }>("/api/policy_yaml/yaml_export/", { policy_id: item._id });
      saveText(`${safeFilename(item.name)}.yml`, data.yaml, "text/yaml;charset=utf-8");
    } catch (error) {
      toast(errorMessage(error, "导出失败"), "error");
    }
  }

  const columns: Column<PolicyItem>[] = [
    {
      key: "name",
      title: "名称",
      render: (row) => (
        <button className="linkbtn xl-cell-main" style={{ fontSize: 13 }} title={row.name} onClick={() => setEditor({ open: true, item: row })} disabled={!canWrite}>
          {row.name}
        </button>
      ),
    },
    {
      key: "desc",
      title: "说明",
      render: (row) => (
        <span className="u-truncate xl-cell-main u-muted" style={{ maxWidth: 260 }} title={row.desc ?? ""}>
          {row.desc || "—"}
        </span>
      ),
    },
    {
      key: "summary",
      title: "启用的能力",
      render: (row) => {
        const summary = policySummary(normalizePolicy(row.policy));
        return (
          <span className="xl-tags">
            {summary.items.map((label) => (
              <Tag key={label}>{label}</Tag>
            ))}
            {summary.more > 0 && <Tag>+{summary.more}</Tag>}
          </span>
        );
      },
    },
    {
      key: "scope",
      title: "绑定分组",
      render: (row) => {
        const scopeId = row.policy?.scope_config?.scope_id;
        if (!scopeId) return <span className="u-dim">—</span>;
        return <span title={scopeId}>{scopeName.get(scopeId) ?? scopeId}</span>;
      },
    },
    {
      key: "update_date",
      title: "更新时间",
      render: (row) => <span className="u-num u-muted">{fmtDate(row.update_date)}</span>,
    },
    {
      key: "actions",
      title: "",
      width: 190,
      render: (row) =>
        canWrite ? (
          <span className="u-row" style={{ justifyContent: "flex-end", gap: 2 }}>
            <Button size="sm" variant="ghost" onClick={() => setEditor({ open: true, item: row })} title="编辑">
              <Pencil size={13} /> 编辑
            </Button>
            <Button size="sm" variant="ghost" icon onClick={() => void exportYaml(row)} title="导出 YAML" aria-label="导出 YAML">
              <Download size={14} />
            </Button>
            <Button size="sm" variant="ghost" icon onClick={() => setClone(row)} title="克隆" aria-label="克隆">
              <Copy size={14} />
            </Button>
            <Button size="sm" variant="ghost" icon onClick={() => setDel(row)} title="删除" aria-label="删除">
              <Trash2 size={14} />
            </Button>
          </span>
        ) : null,
    },
  ];

  return (
    <div className="xl-page">
      <PageHead
        title="任务策略"
        sub="策略是一组扫描开关。任务可以按策略下发，也可以在新建时自己勾选。"
        actions={
          canWrite ? (
            <>
              <Button onClick={() => setImportOpen(true)}>
                <Upload size={14} /> 导入 YAML
              </Button>
              <Button variant="primary" onClick={() => setEditor({ open: true })}>
                <Plus size={14} /> 新建策略
              </Button>
            </>
          ) : undefined
        }
      />

      <Table
        columns={columns}
        rows={list.items}
        rowKey={(row) => row._id}
        loading={list.isLoading}
        error={list.error}
        onRetry={() => void list.refetch()}
        empty={
          <Empty
            action={
              canWrite ? (
                <Button size="sm" onClick={() => setEditor({ open: true })}>
                  <Plus size={13} /> 新建策略
                </Button>
              ) : undefined
            }
          >
            还没有策略
          </Empty>
        }
      />

      <PolicyEditor open={editor.open} onOpenChange={(open) => setEditor((prev) => ({ open, item: open ? prev.item : undefined }))} item={editor.item} />
      <ImportDialog open={importOpen} onOpenChange={setImportOpen} />

      <PromptDialog
        open={clone !== null}
        onOpenChange={(open) => !open && setClone(null)}
        title="克隆策略"
        label="新策略的名称"
        initial={clone ? `${clone.name}-副本` : ""}
        submitText="克隆"
        onSubmit={async (name) => {
          if (!clone) return;
          try {
            await http.post("/api/policy_yaml/clone/", { policy_id: clone._id, name });
            toast(`已克隆为「${name}」`, "ok");
            void invalidate("/api/policy/");
          } catch (error) {
            toast(errorMessage(error, "克隆失败"), "error");
            throw error;
          }
        }}
      >
        {clone && <span className="u-muted">来源：{clone.name}</span>}
      </PromptDialog>

      <ConfirmDialog
        open={del !== null}
        onOpenChange={(open) => !open && setDel(null)}
        title={`删除策略「${del?.name ?? ""}」？`}
        confirmText="删除"
        danger
        loading={remove.loading}
        onConfirm={() => del && remove.run(del).catch(() => setDel(null))}
      >
        已经按这个策略下发的任务不受影响。
      </ConfirmDialog>
    </div>
  );
}
