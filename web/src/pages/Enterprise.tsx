/** 企业信息：风鸟凭证配置、企业搜索、控股集团异步采集、备案域名入组资产分组。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { Building2, KeyRound, Link2, Search } from "lucide-react";

import {
  Button,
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
  useToast,
  type Column,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { errorMessage, http } from "../lib/api";
import { useAction, useInvalidate, useList } from "../lib/query";
import { fmtDate } from "../lib/format";
import type {
  AttachResult,
  FengniaoConfigView,
  FengniaoGroupDoc,
  FengniaoGroupItem,
  FengniaoJobDoc,
  ScopeItem,
  SearchEntItem,
} from "../lib/types";

/** 控股穿透层数（与后端 collect 参数一致：0~3） */
const DEPTH_OPTIONS = [
  { value: "0", label: "仅母公司" },
  { value: "1", label: "1 层（一级子公司）" },
  { value: "2", label: "2 层" },
  { value: "3", label: "3 层" },
];
const RATIO_OPTIONS = [
  { value: "100", label: "100%（全资）" },
  { value: "80", label: "≥ 80%" },
  { value: "50", label: "≥ 50%" },
];

export default function Enterprise() {
  useShellTitle("企业信息");
  const { canWrite } = useAuth();
  const toast = useToast();
  const invalidate = useInvalidate();

  const config = useQuery({
    queryKey: ["fengniao-config"],
    queryFn: ({ signal }) =>
      http.get<FengniaoConfigView>("/api/fengniao/config/", {}, signal),
    refetchOnWindowFocus: false,
  });
  const groups = useQuery({
    queryKey: ["fengniao-groups"],
    queryFn: ({ signal }) =>
      http.get<{ items: FengniaoGroupItem[] }>("/api/fengniao/groups/", { limit: "50" }, signal),
    refetchOnWindowFocus: false,
  });
  const scopes = useList<ScopeItem>("/api/asset_scope/", { page: 1, size: 100, filter: {} });

  /* ---------------------------------------------------------- 凭证 */
  const [tokenOpen, setTokenOpen] = React.useState(false);
  const [tokenValue, setTokenValue] = React.useState("");
  const [testing, setTesting] = React.useState(false);

  const saveToken = useAction(async () => {
    await http.post("/api/fengniao/config/", { token: tokenValue.trim() });
  }, {
    success: "凭证已保存",
    error: "保存失败",
    onSuccess: () => {
      setTokenOpen(false);
      setTokenValue("");
      void config.refetch();
    },
  });

  const clearToken = useAction(async () => {
    await http.post("/api/fengniao/config/", { clear: true });
  }, {
    success: "凭证已清除",
    error: "清除失败",
    onSuccess: () => void config.refetch(),
  });

  async function testConn() {
    setTesting(true);
    try {
      const result = await http.post<{ ok?: boolean; message?: string; sample?: string }>(
        "/api/fengniao/test/",
        {},
      );
      if (result.ok) {
        toast(result.message || "连接正常", "ok");
      } else {
        toast(result.message || "连接失败", "error");
      }
    } catch (error) {
      toast(errorMessage(error, "连接失败，请检查凭证"), "error");
    } finally {
      setTesting(false);
    }
  }

  /* ---------------------------------------------------------- 搜索 */
  const [keyword, setKeyword] = React.useState("");
  const [results, setResults] = React.useState<SearchEntItem[] | null>(null);
  const [picked, setPicked] = React.useState<SearchEntItem | null>(null);
  const [searching, setSearching] = React.useState(false);

  async function runSearch() {
    const word = keyword.trim();
    if (!word) return;
    setSearching(true);
    try {
      const result = await http.get<{ items: SearchEntItem[] }>("/api/fengniao/search/", {
        keyword: word,
      });
      setResults(result.items ?? []);
      setPicked(null);
    } catch (error) {
      toast(errorMessage(error, "搜索失败，请先配置风鸟凭证"), "error");
    } finally {
      setSearching(false);
    }
  }

  /* ---------------------------------------------------------- 采集 */
  const [depth, setDepth] = React.useState("3");
  const [ratio, setRatio] = React.useState("100");
  const [maxCompanies, setMaxCompanies] = React.useState("0");
  const [maxRecords, setMaxRecords] = React.useState("500");
  const [job, setJob] = React.useState<FengniaoJobDoc | null>(null);
  const timerRef = React.useRef<number | null>(null);

  React.useEffect(() => () => {
    if (timerRef.current) window.clearInterval(timerRef.current);
  }, []);

  const collect = useAction(async () => {
    return http.post<{ job_id: string }>("/api/fengniao/collect/", {
      keyword: picked?.entName ?? keyword.trim(),
      entid: picked?.entid || undefined,
      ent_name: picked?.entName || undefined,
      max_depth: Number(depth),
      min_ratio: Number(ratio),
      max_companies: Number(maxCompanies) || 0,
      max_records: Number(maxRecords) || 500,
    });
  }, {
    success: "采集任务已开始",
    error: "采集投递失败",
    onSuccess: (result) => {
      setJob({ _id: result.job_id, status: "queued", progress_done: 0 });
      if (timerRef.current) window.clearInterval(timerRef.current);
      timerRef.current = window.setInterval(() => void poll(result.job_id), 1500);
    },
  });

  async function poll(pollId: string) {
    try {
      const result = await http.get<{ job: FengniaoJobDoc }>("/api/fengniao/job/", {
        job_id: pollId,
      });
      setJob(result.job);
      if (result.job.status === "done" || result.job.status === "error") {
        if (timerRef.current) window.clearInterval(timerRef.current);
        timerRef.current = null;
        if (result.job.status === "done") {
          void groups.refetch();
          invalidate();
          toast(`集团采集完成，新域名 ${result.job.new_domain_count ?? 0} 个`, "ok");
        } else {
          toast(result.job.error ?? "采集失败", "error");
        }
      }
    } catch {
      /* 单次轮询失败下次再试 */
    }
  }

  /* ---------------------------------------------------------- 集团详情与入组 */
  const [groupId, setGroupId] = React.useState("");
  const [attachScope, setAttachScope] = React.useState("");

  const groupDetail = useQuery({
    queryKey: ["fengniao-group", groupId],
    queryFn: ({ signal }) =>
      http.get<FengniaoGroupDoc>("/api/fengniao/group/", { id: groupId }, signal),
    enabled: groupId !== "",
    refetchOnWindowFocus: false,
  });

  const attach = useAction(async (nodeEntid: string | undefined) => {
    return http.post<AttachResult>("/api/fengniao/attach_scope/", {
      group_doc_id: groupId,
      node_entid: nodeEntid || undefined,
      include_children: true,
      scope_id: attachScope || undefined,
    });
  }, {
    success: (result) =>
      `已入组：${result.company_count} 家公司 / ${result.host_count} 个域名，新增 ${result.new_domain_count} 个`,
    error: "入组失败",
    onSuccess: () => {
      void groupDetail.refetch();
      invalidate();
    },
  });

  const groupColumns: Column<FengniaoGroupItem>[] = [
    {
      key: "root_name",
      title: "集团",
      render: (row) => (
        <span className="xl-cell-main">
          <Building2 size={13} style={{ marginRight: 6, verticalAlign: -2 }} />
          {row.root_name || "—"}
        </span>
      ),
    },
    { key: "company_count", title: "公司", align: "right", render: (row) => <span className="u-num">{row.company_count}</span> },
    { key: "domain_count", title: "备案域名", align: "right", render: (row) => <span className="u-num">{row.domain_count}</span> },
    { key: "app_count", title: "APP", align: "right", render: (row) => <span className="u-num">{row.app_count}</span> },
    { key: "mini_count", title: "小程序", align: "right", render: (row) => <span className="u-num">{row.mini_count}</span> },
    {
      key: "failed_count",
      title: "失败",
      align: "right",
      render: (row) =>
        row.failed_count ? <span className="u-num" style={{ color: "var(--rose)" }}>{row.failed_count}</span> : <span className="u-dim">0</span>,
    },
    {
      key: "create_time",
      title: "采集时间",
      render: (row) => <span className="u-dim">{fmtDate(row.create_time ?? "")}</span>,
    },
    {
      key: "actions",
      title: "",
      align: "right",
      render: (row) => (
        <Button size="sm" onClick={() => setGroupId(row.id)}>
          查看
        </Button>
      ),
    },
  ];

  const nodes = groupDetail?.data?.companies ?? [];
  const busy = job?.status === "queued" || job?.status === "running";

  return (
    <div className="xl-page">
      <PageHead
        title="企业信息"
        sub="接入美亚风鸟企业情报：搜索企业、沿控股链穿透采集子公司备案 / APP / 小程序台账，域名一键入组资产分组。"
        actions={
          canWrite && (
            <Button onClick={() => setTokenOpen(true)}>
              <KeyRound size={14} /> 凭证
            </Button>
          )
        }
      />

      <Panel title="风鸟凭证">
        <div className="ent-cred">
          <StatusDot tone={config.data?.configured ? "jade" : "rose"}>
            {config.data?.configured ? "已配置" : "未配置"}
          </StatusDot>
          {config.data?.configured ? (
            <span className="u-dim u-mono">
              {config.data.masked}
              {config.data.exp_text ? ` · 过期于 ${config.data.exp_text}` : ""}
            </span>
          ) : (
            <span className="u-dim">浏览器登录 riskbird.com 后复制 token cookie，点右上角「凭证」录入。</span>
          )}
          {config.data?.configured && canWrite && (
            <>
              <Button size="sm" loading={testing} onClick={() => void testConn()}>
                测试连接
              </Button>
              <Button size="sm" variant="ghost" onClick={() => void clearToken.run()}>
                清除
              </Button>
            </>
          )}
        </div>
      </Panel>

      <Panel title="搜索与采集">
        <div className="ent-search">
          <Field label="企业关键词">
            <Input
              value={keyword}
              placeholder="公司名或关键词，例如：某某科技股份有限公司"
              onChange={(event) => setKeyword(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") void runSearch();
              }}
            />
          </Field>
          <Button loading={searching} disabled={!keyword.trim()} onClick={() => void runSearch()}>
            <Search size={14} /> 搜索
          </Button>
        </div>

        {results && results.length === 0 && (
          <div className="u-dim" style={{ marginTop: 10 }}>风鸟没有返回匹配企业。</div>
        )}
        {results && results.length > 0 && (
          <div className="ent-results">
            {results.map((item) => (
              <button
                key={item.entid}
                type="button"
                className={`ent-result${picked?.entid === item.entid ? " is-active" : ""}`}
                onClick={() => setPicked(item)}
              >
                <span className="ent-result__name">{item.entName}</span>
                {item.entStatus && <span className="u-dim">{item.entStatus}</span>}
              </button>
            ))}
          </div>
        )}

        <div className="ent-params">
          <Field label="穿透层数">
            <Select value={depth} onChange={(event) => setDepth(event.target.value)}>
              {DEPTH_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </Select>
          </Field>
          <Field label="控股比例">
            <Select value={ratio} onChange={(event) => setRatio(event.target.value)}>
              {RATIO_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </Select>
          </Field>
          <Field label="公司数上限" hint="0 表示不限制">
            <Input
              type="number"
              min={0}
              value={maxCompanies}
              onChange={(event) => setMaxCompanies(event.target.value)}
            />
          </Field>
          <Field label="单企数据上限">
            <Input
              type="number"
              min={50}
              max={500}
              value={maxRecords}
              onChange={(event) => setMaxRecords(event.target.value)}
            />
          </Field>
          {canWrite && (
            <Button
              variant="primary"
              loading={collect.loading || busy}
              disabled={!picked && !keyword.trim()}
              onClick={() => collect.run()}
            >
              <Link2 size={14} /> 开始采集
            </Button>
          )}
        </div>
        {job && (
          <div className="ent-job">
            {busy ? (
              <span className="u-dim">
                第 {job.progress_depth ?? 0} 层 · 正在采集 {job.progress_current || "…"} · 已完成 {job.progress_done ?? 0} 家
              </span>
            ) : job.status === "error" ? (
              <span style={{ color: "var(--rose)" }}>{job.error}</span>
            ) : (
              <span className="u-dim">采集完成，集团数据已入库。</span>
            )}
          </div>
        )}
      </Panel>

      <Panel title="已采集集团" extra={<span className="u-muted">{groups.data?.items.length ?? 0} 个</span>}>
        <Table<FengniaoGroupItem>
          columns={groupColumns}
          rows={groups.data?.items ?? []}
          rowKey={(row) => row.id}
          loading={groups.isPending}
          error={groups.error ? errorMessage(groups.error, "集团列表加载失败") : null}
          onRetry={() => void groups.refetch()}
          empty={<Empty>还没有集团数据。搜索企业并开始采集。</Empty>}
        />
      </Panel>

      {/* 凭证录入 */}
      <Drawer open={tokenOpen} onOpenChange={setTokenOpen} size="md" title="风鸟凭证">
        <Field
          label="token cookie"
          hint="登录 riskbird.com 后，浏览器 DevTools 里复制 token cookie 的值（支持整段 token=xxx 粘贴）"
        >
          <Input
            value={tokenValue}
            placeholder="eyJhbGciOi…"
            onChange={(event) => setTokenValue(event.target.value)}
          />
        </Field>
        <div className="u-row" style={{ gap: 10, marginTop: 16 }}>
          <Button variant="primary" loading={saveToken.loading} disabled={!tokenValue.trim()} onClick={() => saveToken.run()}>
            保存
          </Button>
          <Button variant="ghost" onClick={() => setTokenOpen(false)}>
            取消
          </Button>
        </div>
      </Drawer>

      {/* 集团详情 */}
      <Drawer open={groupId !== ""} onOpenChange={(open) => { if (!open) setGroupId(""); }} size="xl" title="集团详情">
        {groupDetail.isPending && <div className="u-dim">加载中…</div>}
        {groupDetail.error && <div className="u-dim">{errorMessage(groupDetail.error, "加载失败")}</div>}
        {groupDetail.data && (
          <div className="ent-detail">
            <div className="ent-meta">
              <span className="xl-cell-main">{groupDetail.data.root?.entName || "—"}</span>
              <span className="u-dim">
                {nodes.length} 家公司 · {groupDetail.data.failed?.length ?? 0} 条失败 · 采集于{" "}
                {fmtDate(groupDetail.data.create_time ?? "")}
              </span>
            </div>

            {canWrite && (
              <div className="ent-attach">
                <Field label="入组目标">
                  <Select value={attachScope} onChange={(event) => setAttachScope(event.target.value)}>
                    <option value="">新建资产分组（以集团命名）</option>
                    {scopes.items.map((scope) => (
                      <option key={scope._id} value={scope._id}>并入：{scope.name}</option>
                    ))}
                  </Select>
                </Field>
                <Button
                  loading={attach.loading}
                  onClick={() => attach.run(undefined)}
                >
                  整个集团入组
                </Button>
              </div>
            )}

            {nodes.map((node) => (
              <details key={node.entid} className="ent-node">
                <summary>
                  <span className="ent-node__name">{node.entName || node.entid}</span>
                  <span className="u-dim">第 {node.depth} 层{node.invest_ratio ? ` · 持股 ${node.invest_ratio}` : ""}</span>
                  <span className="u-dim">
                    备案 {node.icp.length} · APP {node.app.length} · 小程序 {node.miniprogram.length}
                  </span>
                  {node.error ? (
                    <span style={{ color: "var(--rose)" }}>采集失败</span>
                  ) : node.asset_saved ? (
                    <Tag>已入组</Tag>
                  ) : (
                    <span className="u-dim">未入组</span>
                  )}
                </summary>
                <div className="ent-node__body">
                  {node.path && <div className="u-dim">路径：{node.path}</div>}
                  {node.icp.length > 0 && (
                    <div className="ent-node__rows">
                      {node.icp.slice(0, 20).map((row, index) => (
                        <div key={`${row.hostname}-${index}`} className="ent-node__row">
                          <span className="u-mono">{row.hostname || "—"}</span>
                          <span className="u-dim">{row.webname || ""} {row.icpnum || ""}</span>
                        </div>
                      ))}
                      {node.icp.length > 20 && (
                        <div className="u-dim">… 共 {node.icp.length} 条备案</div>
                      )}
                    </div>
                  )}
                  {node.app.length > 0 && (
                    <div className="ent-node__rows">
                      {node.app.slice(0, 10).map((row, index) => (
                        <div key={`${row.appname}-${index}`} className="ent-node__row">
                          <span>{row.appname || "—"}</span>
                          <span className="u-dim">{row.downloadCountLevel || ""}</span>
                        </div>
                      ))}
                      {node.app.length > 10 && <div className="u-dim">… 共 {node.app.length} 个 APP</div>}
                    </div>
                  )}
                  {node.miniprogram.length > 0 && (
                    <div className="ent-node__rows">
                      {node.miniprogram.slice(0, 10).map((row, index) => (
                        <div key={`${row.name}-${index}`} className="ent-node__row">
                          <span>{row.name || "—"}</span>
                          <span className="u-dim">{row.cate || ""}</span>
                        </div>
                      ))}
                      {node.miniprogram.length > 10 && (
                        <div className="u-dim">… 共 {node.miniprogram.length} 个小程序</div>
                      )}
                    </div>
                  )}
                  {node.error && <div style={{ color: "var(--rose)" }}>{node.error}</div>}
                  {canWrite && !node.error && !node.asset_saved && node.icp.length > 0 && (
                    <Button size="sm" loading={attach.loading} onClick={() => attach.run(node.entid)}>
                      仅该公司及其子公司入组
                    </Button>
                  )}
                </div>
              </details>
            ))}
            {nodes.length === 0 && <Empty>这个集团没有公司节点。</Empty>}
          </div>
        )}
      </Drawer>
    </div>
  );
}
