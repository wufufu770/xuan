/** 新建任务：按已有策略下发，或直接勾选开关；右侧实时预览会执行哪些阶段。 */
import * as React from "react";
import { Button, Drawer, Field, Input, Segmented, Select, Switch, Textarea } from "../ui";
import { StagePreview } from "../app/StagePreview";
import { useAuth } from "../app/auth";
import { http } from "../lib/api";
import { capabilityOf, describeMissing, useCapabilities } from "../lib/capabilities";
import { useAction, useInvalidate, useList } from "../lib/query";
import { normalizePolicy, policyStageStates } from "../lib/policy";
import { stageStatesFrom } from "../lib/stageState";
import { STAGES } from "../lib/task";
import { DOMAIN_BRUTE_TYPES, POLICY_DEFAULTS, PORT_SCAN_TYPES, type PolicyItem } from "../lib/types";

type Mode = "policy" | "custom";

interface SwitchDef {
  key: string;
  label: string;
}

const SWITCH_GROUPS: Array<{ title: string; items: SwitchDef[] }> = [
  {
    title: "域名发现",
    items: [
      { key: "domain_brute", label: "域名爆破" },
      { key: "alt_dns", label: "DNS 智能生成" },
      { key: "arl_search", label: "ARL 历史查询" },
      { key: "dns_query_plugin", label: "被动收集" },
      { key: "findvhost", label: "Host 碰撞" },
    ],
  },
  {
    title: "端口与证书",
    items: [
      { key: "port_scan", label: "端口扫描" },
      { key: "ssl_cert", label: "SSL 证书获取" },
      { key: "skip_scan_cdn_ip", label: "跳过 CDN IP" },
    ],
  },
  {
    title: "站点",
    items: [
      { key: "site_identify", label: "站点发现与识别" },
      { key: "site_capture", label: "站点截图" },
      { key: "site_spider", label: "站点爬虫" },
      { key: "search_engines", label: "搜索引擎调用" },
      { key: "web_info_hunter", label: "WIH 调用" },
      { key: "file_leak", label: "目录扫描" },
    ],
  },
  {
    title: "深度与研判",
    items: [
      { key: "wayback_backtrack", label: "Wayback 历史回溯" },
      { key: "bing_deep", label: "Bing 深度搜索" },
      { key: "js_deep", label: "JS 深度分析" },
      { key: "framework_probe", label: "框架驱动探测" },
      { key: "ai_judge", label: "AI 资产研判" },
      { key: "shadow_asset", label: "影子资产识别" },
      { key: "bface_discover", label: "B 面发现" },
      { key: "npoc_service_detection", label: "服务协议识别" },
    ],
  },
];

/** 与后端 /api/policy/add/ 的默认值保持一致 */
function customDefaults(): Record<string, unknown> {
  const policy = POLICY_DEFAULTS;
  return {
    domain_brute: policy.domain_config.domain_brute,
    domain_brute_type: policy.domain_config.domain_brute_type,
    alt_dns: policy.domain_config.alt_dns,
    arl_search: policy.domain_config.arl_search,
    dns_query_plugin: policy.domain_config.dns_query_plugin,
    findvhost: policy.domain_config.findvhost,
    wayback_backtrack: policy.domain_config.wayback_backtrack,
    bface_discover: policy.domain_config.bface_discover,
    bing_deep: policy.domain_config.bing_deep,
    js_deep: policy.site_config.js_deep,
    framework_probe: policy.site_config.framework_probe,
    ai_judge: policy.site_config.ai_judge,
    shadow_asset: policy.domain_config.shadow_asset,
    port_scan: policy.ip_config.port_scan,
    port_scan_type: policy.ip_config.port_scan_type,
    port_custom: policy.ip_config.port_custom,
    ssl_cert: policy.ip_config.ssl_cert,
    skip_scan_cdn_ip: policy.ip_config.skip_scan_cdn_ip,
    site_identify: policy.site_config.site_identify,
    site_capture: policy.site_config.site_capture,
    site_spider: policy.site_config.site_spider,
    search_engines: policy.site_config.search_engines,
    web_info_hunter: policy.site_config.web_info_hunter,
    file_leak: policy.file_leak,
    npoc_service_detection: policy.npoc_service_detection,
  };
}

const PORT_LIST = /^\d{1,5}(-\d{1,5})?(\s*,\s*\d{1,5}(-\d{1,5})?)*$/;

function splitTargets(text: string): string[] {
  return [...new Set(text.split(/[\s,，;；]+/).map((item) => item.trim().toLowerCase()).filter(Boolean))];
}

export function TaskCreate({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { canWrite } = useAuth();
  const invalidate = useInvalidate();
  const caps = useCapabilities();
  const [mode, setMode] = React.useState<Mode>("policy");
  const [name, setName] = React.useState("");
  const [target, setTarget] = React.useState("");
  const [policyId, setPolicyId] = React.useState("");
  const [options, setOptions] = React.useState<Record<string, unknown>>(customDefaults);
  const [error, setError] = React.useState("");
  const [autoDisabled, setAutoDisabled] = React.useState<string[]>([]);

  React.useEffect(() => {
    if (open) {
      setName("");
      setTarget("");
      setPolicyId("");
      setOptions(customDefaults());
      setError("");
      setAutoDisabled([]);
    }
  }, [open]);

  // 开关键名与能力 id 一致；依赖缺失的开关置灰并自动关闭
  const capOf = React.useCallback(
    (key: string) => capabilityOf(caps.data, key),
    [caps.data],
  );
  React.useEffect(() => {
    if (!caps.data) return;
    // 不可用的开关同步列出提示，别让"自动关闭"悄悄发生
    setAutoDisabled(
      SWITCH_GROUPS
        .flatMap((group) => group.items)
        .filter((item) => {
          const cap = capabilityOf(caps.data, item.key);
          return cap && !cap.ok;
        })
        .map((item) => item.label),
    );
    setOptions((prev) => {
      let changed = false;
      const next = { ...prev };
      for (const key of Object.keys(next)) {
        const cap = capabilityOf(caps.data, key);
        if (cap && !cap.ok && Boolean(next[key])) {
          next[key] = false;
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [caps.data]);

  const policies = useList<PolicyItem>("/api/policy/", { page: 1, size: 100, filter: {} }, { enabled: open && mode === "policy" });

  const effectivePolicyId = policyId || policies.items[0]?._id || "";
  const pickedPolicy = policies.items.find((item) => item._id === effectivePolicyId);
  // 策略预览与自定义开关同口径：能力依赖缺失时对应阶段置灰，
  // 避免预览显示会执行、后端实际被门控跳过的落差；gated 是被翻灰的阶段名，用于提示
  const policyPreview = React.useMemo(() => {
    if (!pickedPolicy) return { states: {}, gated: [] as string[] };
    const base = policyStageStates(normalizePolicy(pickedPolicy.policy));
    const states = { ...base };
    const gated: string[] = [];
    for (const item of STAGES) {
      if (!item.option || base[item.stage] !== "enabled") continue;
      const cap = capabilityOf(caps.data, item.option);
      if (cap && !cap.ok) {
        states[item.stage] = "disabled";
        gated.push(item.name);
      }
    }
    return { states, gated };
  }, [pickedPolicy, caps.data]);

  const create = useAction(
    async (vars: { mode: Mode; name: string; target: string; policyId: string; options: Record<string, unknown> }) => {
      if (vars.mode === "policy") {
        const data = await http.post<{ items?: unknown[] } | null>("/api/task/policy/", {
          name: vars.name,
          task_tag: "task",
          target: vars.target,
          policy_id: vars.policyId,
        });
        return data?.items?.length ?? 0;
      }
      const result = await http.post<{ items?: unknown[] } | null>("/api/task/", {
        name: vars.name,
        target: vars.target,
        ...vars.options,
      });
      return result?.items?.length ?? 0;
    },
    {
      success: (count) => `已创建 ${count} 个任务，已进入队列`,
      error: "创建失败",
      onSuccess: () => {
        void invalidate("/api/task/");
        onOpenChange(false);
      },
    },
  );

  const targets = splitTargets(target);

  // 自定义开关模式同样标注被门控的阶段（策略模式用 policyPreview.gated）
  const customGated = React.useMemo(() => {
    const states = stageStatesFrom(options);
    return STAGES
      .filter((item) => {
        if (!item.option || states[item.stage] !== "enabled") return false;
        const cap = capabilityOf(caps.data, item.option);
        return cap && !cap.ok;
      })
      .map((item) => item.name);
  }, [options, caps.data]);

  function submit(event: React.FormEvent) {
    event.preventDefault();
    if (create.loading) return;
    if (!name.trim()) return setError("请填写任务名称");
    if (targets.length === 0) return setError("请填写任务目标");
    if (mode === "policy" && !effectivePolicyId) return setError("请选择任务策略，或改用自定义开关");
    if (mode === "custom" && options.port_scan && options.port_scan_type === "custom" && !PORT_LIST.test(String(options.port_custom ?? ""))) {
      return setError("自定义端口格式应为 80,443,1000-2000");
    }
    setError("");
    create.run({ mode, name: name.trim(), target: targets.join(","), policyId: effectivePolicyId, options }).catch(() => undefined);
  }

  return (
    <Drawer
      open={open}
      onOpenChange={onOpenChange}
      title="新建任务"
      description="提交后进入队列，由 worker 执行"
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button variant="primary" type="submit" form="task-create" loading={create.loading} disabled={!canWrite}>
            创建任务
          </Button>
        </>
      }
    >
      <form id="task-create" className="tc" onSubmit={submit} noValidate>
        <div className="tc__form">
          {!canWrite && <div className="xl-inline-note xl-inline-note--warn">当前角色为只读，不能创建任务。</div>}
          {error && <div className="xl-inline-note xl-inline-note--warn">{error}</div>}
          {mode === "custom" && autoDisabled.length > 0 && (
            <div className="xl-inline-note xl-inline-note--info">
              依赖缺失暂不可用（开关已自动关闭）：{autoDisabled.join("、")}
            </div>
          )}
          <Field label="任务名称" required>
            <Input value={name} onChange={(event) => setName(event.target.value)} placeholder="例如：某客户 12 月资产摸排" autoFocus maxLength={80} />
          </Field>
          <Field
            label="任务目标"
            required
            hint={
              targets.length > 0
                ? `共 ${targets.length} 个目标。每个域名生成一个任务，所有 IP 合并为一个任务。`
                : "域名、IP 或 CIDR；逗号、空格或换行分隔"
            }
          >
            <Textarea mono rows={4} value={target} onChange={(event) => setTarget(event.target.value)} placeholder={"example.com\nwww.example.org\n192.168.1.0/24"} spellCheck={false} />
          </Field>

          <Field label="下发方式">
            <Segmented
              value={mode}
              options={[
                { key: "policy", label: "按策略" },
                { key: "custom", label: "自定义开关" },
              ]}
              onChange={setMode}
            />
          </Field>

          {mode === "policy" ? (
            <>
              <Field label="任务策略" required hint={pickedPolicy?.desc || undefined}>
                <Select value={effectivePolicyId} onChange={(event) => setPolicyId(event.target.value)}>
                  {policies.items.length === 0 && (
                    <option value="">{policies.isLoading ? "策略加载中…" : "（还没有策略）"}</option>
                  )}
                  {policies.items.map((item) => (
                    <option key={item._id} value={item._id}>
                      {item.name}
                    </option>
                  ))}
                </Select>
              </Field>
              {policies.items.length === 0 && !policies.isLoading && (
                <div className="xl-inline-note xl-inline-note--info">还没有任务策略。可以切到「自定义开关」直接创建，或先到「任务策略」页新建一个。</div>
              )}
              {policyPreview.gated.length > 0 && (
                <div className="xl-inline-note xl-inline-note--warn">
                  有 {policyPreview.gated.length} 个阶段因依赖缺失不会执行：{policyPreview.gated.join("、")}
                </div>
              )}
            </>
          ) : (
            <>
              {SWITCH_GROUPS.map((group) => (
                <div className="sw-group" key={group.title}>
                  <div className="sw-group__title">{group.title}</div>
                  <div className="sw-grid">
                    {group.items.map((item) => {
                      const cap = capOf(item.key);
                      const disabled = Boolean(cap && !cap.ok);
                      return (
                        <label
                          className="sw-item"
                          key={item.key}
                          title={disabled ? `依赖缺失：${describeMissing(cap?.missing ?? [])}` : undefined}
                          style={disabled ? { opacity: 0.5 } : undefined}
                        >
                          <span>
                            {item.label}
                            {disabled && <span className="u-muted">（不可用）</span>}
                          </span>
                          <Switch
                            checked={Boolean(options[item.key])}
                            disabled={disabled}
                            onCheckedChange={(checked) => setOptions((prev) => ({ ...prev, [item.key]: checked }))}
                          />
                        </label>
                      );
                    })}
                    {group.title === "域名发现" && Boolean(options.domain_brute) && (
                      <label className="sw-item sw-item--select">
                        <span>爆破字典</span>
                        <Select
                          small
                          auto
                          value={String(options.domain_brute_type ?? "big")}
                          onChange={(event) => setOptions((prev) => ({ ...prev, domain_brute_type: event.target.value }))}
                        >
                          {DOMAIN_BRUTE_TYPES.map((item) => (
                            <option key={item.value} value={item.value}>
                              {item.label}
                            </option>
                          ))}
                        </Select>
                      </label>
                    )}
                    {group.title === "端口与证书" && Boolean(options.port_scan) && (
                      <>
                        <label className="sw-item sw-item--select">
                          <span>端口范围</span>
                          <Select
                            small
                            auto
                            value={String(options.port_scan_type ?? "test")}
                            onChange={(event) => setOptions((prev) => ({ ...prev, port_scan_type: event.target.value }))}
                          >
                            {PORT_SCAN_TYPES.map((item) => (
                              <option key={item.value} value={item.value}>
                                {item.label}
                              </option>
                            ))}
                          </Select>
                        </label>
                        {options.port_scan_type === "custom" && (
                          <label className="sw-item sw-item--select">
                            <span>自定义端口</span>
                            <Input
                              small
                              auto
                              mono
                              value={String(options.port_custom ?? "")}
                              onChange={(event) => setOptions((prev) => ({ ...prev, port_custom: event.target.value }))}
                              placeholder="80,443,8080-8090"
                            />
                          </label>
                        )}
                      </>
                    )}
                  </div>
                </div>
              ))}
            </>
          )}
        </div>

        <aside className="tc__side">
          <StagePreview
            states={mode === "policy" ? policyPreview.states : stageStatesFrom(options)}
            gatedStages={mode === "policy" ? policyPreview.gated : customGated}
          />
        </aside>
      </form>
    </Drawer>
  );
}
