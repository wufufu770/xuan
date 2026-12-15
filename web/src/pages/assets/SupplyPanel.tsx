/** 供应链反查：FOFA 横向找同类资产（favicon hash / 标题 / IP 段），新资产回流资产库并打标 supply_chain。 */
import * as React from "react";
import { Radar } from "lucide-react";
import { Button, Field, Input, Switch } from "../../ui";
import { http } from "../../lib/api";
import { useAction } from "../../lib/query";

interface ReverseItem {
  type: string;
  site?: string;
  domain?: string;
  title?: string;
  ip?: string;
  probed?: boolean;
}

interface ReverseResult {
  ok: boolean;
  message?: string;
  query?: string;
  query_type?: string;
  result_count?: number;
  new_site_count?: number;
  new_domain_count?: number;
  skipped_out_of_scope?: number;
  items?: ReverseItem[];
  hint?: string;
}

const EMPTY_FORM = { favicon_hash: "", title: "", ip_cidr: "", max_records: "100" };

export function SupplyPanel() {
  const [form, setForm] = React.useState(EMPTY_FORM);
  const [probe, setProbe] = React.useState(true);
  const [result, setResult] = React.useState<ReverseResult | null>(null);

  const reverse = useAction(
    () =>
      http.post<ReverseResult>("/api/supply_chain/reverse", {
        ...(form.favicon_hash.trim() ? { favicon_hash: form.favicon_hash.trim() } : {}),
        ...(form.title.trim() ? { title: form.title.trim() } : {}),
        ...(form.ip_cidr.trim() ? { ip_cidr: form.ip_cidr.trim() } : {}),
        max_records: Math.min(Math.max(Number(form.max_records) || 100, 1), 1000),
        probe,
      }),
    {
      success: null,
      error: "反查请求失败",
      onSuccess: (payload) => setResult(payload),
    },
  );

  const filled = form.favicon_hash.trim() || form.title.trim() || form.ip_cidr.trim();
  const items = result?.items ?? [];

  return (
    <div className="xl-section">
      <div className="xl-inline-note xl-inline-note--info">
        用测绘引擎（FOFA）按 favicon 哈希、站点标题或 IP 段横向反查同类资产；发现的新站点/域名会回流到资产库并打「supply_chain」标签。四选一填写即可。
      </div>

      <form
        className="rule-form"
        onSubmit={(event) => {
          event.preventDefault();
          if (!filled) return;
          reverse.run().catch(() => undefined);
        }}
      >
        <Field label="Favicon 哈希（mmh3）">
          <Input
            mono
            value={form.favicon_hash}
            onChange={(event) => setForm((prev) => ({ ...prev, favicon_hash: event.target.value }))}
            placeholder="例如 -1234567890"
            spellCheck={false}
          />
        </Field>
        <Field label="站点标题">
          <Input
            value={form.title}
            onChange={(event) => setForm((prev) => ({ ...prev, title: event.target.value }))}
            placeholder="例如 某管理平台登录页"
            maxLength={64}
          />
        </Field>
        <Field label="IP 或 CIDR">
          <Input
            mono
            value={form.ip_cidr}
            onChange={(event) => setForm((prev) => ({ ...prev, ip_cidr: event.target.value }))}
            placeholder="例如 1.2.3.0/24"
            spellCheck={false}
          />
        </Field>
        <Field label="最大条数">
          <Input
            mono
            type="number"
            min={1}
            max={1000}
            value={form.max_records}
            onChange={(event) => setForm((prev) => ({ ...prev, max_records: event.target.value }))}
          />
        </Field>
        <Field label="探活新站点">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <Switch checked={probe} onCheckedChange={setProbe} aria-label="探活新站点后入库" />
            <span className="u-dim">{probe ? "探活后入库" : "直接入库"}</span>
          </span>
        </Field>
        <Button variant="primary" type="submit" loading={reverse.loading} disabled={!filled}>
          <Radar size={14} /> 开始反查
        </Button>
      </form>

      {result && !result.ok && (
        <div className="xl-inline-note xl-inline-note--info">{result.message ?? "未执行反查"}</div>
      )}

      {result?.ok && (
        <>
          <div className="stat-grid">
            <div className="stat">
              <span className="stat__label">命中</span>
              <span className="stat__value">{result.result_count ?? 0}</span>
              <span className="stat__foot">{result.query_type} · {result.query}</span>
            </div>
            <div className="stat">
              <span className="stat__label">新站点</span>
              <span className="stat__value stat__value--accent">{result.new_site_count ?? 0}</span>
              <span className="stat__foot">已回流资产库</span>
            </div>
            <div className="stat">
              <span className="stat__label">新域名</span>
              <span className="stat__value">{result.new_domain_count ?? 0}</span>
              <span className="stat__foot">已回流资产库</span>
            </div>
            <div className="stat">
              <span className="stat__label">范围外跳过</span>
              <span className="stat__value">{result.skipped_out_of_scope ?? 0}</span>
              <span className="stat__foot">{result.hint}</span>
            </div>
          </div>

          {items.length > 0 && (
            <div className="xl-table-wrap">
              <table className="xl-table">
                <thead>
                  <tr>
                    <th>类型</th>
                    <th>资产</th>
                    <th>标题</th>
                    <th>IP</th>
                    <th>探活</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item, index) => (
                    <tr key={`${item.type}-${item.site ?? item.domain}-${index}`}>
                      <td>{item.type === "site" ? "站点" : "域名"}</td>
                      <td className="u-mono u-truncate" style={{ maxWidth: 420 }} title={item.site ?? item.domain}>
                        {item.site ?? item.domain}
                      </td>
                      <td className="u-muted">{item.title || "—"}</td>
                      <td className="u-mono">{item.ip || "—"}</td>
                      <td className="u-muted">{item.probed ? "是" : "否"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
