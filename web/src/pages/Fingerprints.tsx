/** 指纹库：站点识别规则（body/title/header/icon_hash）与命中统计。 */
import * as React from "react";
import { Plus, RefreshCw, Trash2, Upload } from "lucide-react";

import {
  Button,
  ConfirmDialog,
  Drawer,
  Empty,
  Field,
  Input,
  PageHead,
  Pager,
  SearchInput,
  SwitchRow,
  TabNav,
  Table,
  Tag,
  Textarea,
  type Column,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { http } from "../lib/api";
import { saveFromApi } from "../lib/download";
import { useListState } from "../lib/listState";
import { useAction, useInvalidate, useList } from "../lib/query";
import { fmtDate, fmtNum } from "../lib/format";
import type { FingerprintItem, StatFingerItem } from "../lib/types";

const RULE_HINT = '关键字 body="网页内容" / title="标题" / header="响应头" / icon_hash="哈希值"，用 || 表示或；每段含引号总长须超过 6 个字符（中文关键词至少 5 个字，如 "一站式电子元器件"）。';

type TabKey = "rules" | "stats";

export default function Fingerprints() {
  useShellTitle("指纹库");
  const { canWrite } = useAuth();
  const invalidate = useInvalidate();
  const [tab, setTab] = React.useState<TabKey>("rules");
  const state = useListState({ urlKey: "finger" });
  const [selected, setSelected] = React.useState<Set<string>>(() => new Set());
  const [askDelete, setAskDelete] = React.useState<string[] | null>(null);
  const [detail, setDetail] = React.useState<FingerprintItem | null>(null);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", rule: "" });
  const [importOpen, setImportOpen] = React.useState(false);
  const [importUpdate, setImportUpdate] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);

  const list = useList<FingerprintItem>("/api/fingerprint/", {
    page: state.page,
    size: state.size,
    filter: { name: state.keyword || undefined },
  });
  const stats = useList<StatFingerItem>("/api/stat_finger/", {
    page: state.page,
    size: state.size,
    filter: { name: state.keyword || undefined },
    order: "-cnt",
  });

  const create = useAction(async () => {
    return await http.post("/api/fingerprint/", { name: form.name.trim(), human_rule: form.rule.trim() });
  }, {
    success: "指纹已添加",
    error: "添加失败",
    onSuccess: () => {
      setCreateOpen(false);
      setForm({ name: "", rule: "" });
      void invalidate("/api/fingerprint/");
    },
  });

  const remove = useAction((ids: string[]) => http.post("/api/fingerprint/delete/", { _id: ids }), {
    success: (_result, ids) => `已删除 ${ids.length} 条指纹`,
    error: "删除失败",
    onSuccess: () => {
      setAskDelete(null);
      setSelected(new Set());
      void invalidate("/api/fingerprint/");
    },
  });

  const upload = useAction(async (file: File) => {
    const data = new FormData();
    data.append("file", file);
    if (importUpdate) data.append("update", "true");
    const result = await http.post<{ success_cnt: number; error_cnt: number; repeat_cnt: number; update_cnt: number }>(
      "/api/fingerprint/upload/",
      data,
    );
    return result;
  }, {
    success: (result) =>
      `导入完成：新增 ${result.success_cnt}，更新 ${result.update_cnt}，重复跳过 ${result.repeat_cnt}，格式错误 ${result.error_cnt}`,
    error: "导入失败",
    onSuccess: () => {
      setImportOpen(false);
      void invalidate("/api/fingerprint/");
    },
  });

  const allIds = list.items.map((item) => item._id);
  const busy = create.loading || remove.loading || upload.loading;

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const ruleColumns: Column<FingerprintItem>[] = [
    {
      key: "name",
      title: "名称",
      render: (row) => <span className="xl-cell-main">{row.name}</span>,
    },
    {
      key: "human_rule",
      title: "规则",
      mono: true,
      render: (row) => (
        <button className="linkbtn" onClick={() => setDetail(row)} title="查看完整规则">
          <span className="u-truncate" style={{ maxWidth: 460 }}>
            {row.human_rule}
          </span>
        </button>
      ),
    },
    {
      key: "update_date",
      title: "更新时间",
      mono: true,
      render: (row) => <span className="u-dim">{fmtDate(row.update_date)}</span>,
    },
  ];

  const statColumns: Column<StatFingerItem>[] = [
    { key: "name", title: "指纹", render: (row) => <span className="xl-cell-main">{row.name}</span> },
    {
      key: "cnt",
      title: "命中站点",
      align: "right",
      render: (row) => <span className="u-num">{fmtNum(row.cnt)}</span>,
    },
    {
      key: "share",
      title: "占比",
      render: (row) => {
        const max = Math.max(...stats.items.map((item) => item.cnt), 1);
        return (
          <div className="bar__track">
            <div className="bar__fill" style={{ width: `${Math.max(4, (row.cnt / max) * 100)}%` }} />
          </div>
        );
      },
    },
  ];

  return (
    <div className="xl-page">
      <PageHead
        title="指纹库"
        sub="站点指纹规则用于在页面内容、标题与响应头里识别组件；命中统计来自已扫描站点。"
        actions={
          canWrite && tab === "rules" ? (
            <>
              <Button onClick={() => setImportOpen(true)}>
                <Upload size={14} /> 导入
              </Button>
              <Button onClick={() => void saveFromApi("/api/fingerprint/export/", "fingerprint.yml")}>
                导出
              </Button>
              <Button variant="primary" onClick={() => setCreateOpen(true)}>
                <Plus size={14} /> 新建指纹
              </Button>
            </>
          ) : undefined
        }
      />

      <TabNav
        label="指纹视图"
        items={[
          { key: "rules", label: "指纹规则", count: undefined },
          { key: "stats", label: "命中统计", count: undefined },
        ]}
        current={tab}
        onPick={(key) => {
          setTab(key as TabKey);
          setSelected(new Set());
        }}
      />

      <div className="filters">
        {tab === "rules" && selected.size > 0 && canWrite && (
          <>
            <span className="u-muted">已选 {selected.size} 项</span>
            <Button size="sm" variant="danger" onClick={() => setAskDelete([...selected])}>
              <Trash2 size={13} /> 删除
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              取消
            </Button>
          </>
        )}
        <span className="u-grow" />
        <SearchInput
          value={state.keywordInput}
          onChange={(event) => state.setKeywordInput(event.target.value)}
          placeholder="搜索指纹名称"
          className="w-lg"
        />
        <Button
          icon
          aria-label="刷新"
          onClick={() => void (tab === "rules" ? list.refetch() : stats.refetch())}
        >
          <RefreshCw size={14} />
        </Button>
      </div>

      <div className="panel">
        {tab === "rules" ? (
          <Table<FingerprintItem>
            columns={ruleColumns}
            rows={list.items}
            rowKey={(row) => row._id}
            loading={list.isLoading}
            error={list.error}
            onRetry={() => void list.refetch()}
            empty={<Empty>还没有指纹规则</Empty>}
            selected={canWrite ? selected : undefined}
            onToggleRow={toggle}
            onSelectAll={(checked) => setSelected(checked ? new Set(allIds) : new Set())}
          />
        ) : (
          <Table<StatFingerItem>
            columns={statColumns}
            rows={stats.items}
            rowKey={(row) => row._id}
            loading={stats.isLoading}
            error={stats.error}
            onRetry={() => void stats.refetch()}
            empty={<Empty>还没有命中统计，跑完任务后这里会汇总各指纹的命中站点数</Empty>}
          />
        )}
        <div className="table-foot">
          <span className="u-grow" />
          <Pager
            page={state.page}
            size={state.size}
            total={tab === "rules" ? list.total : stats.total}
            onPageChange={(next) => state.setPage(next)}
            onSizeChange={(next) => state.setSize(next)}
          />
        </div>
      </div>

      <Drawer
        open={createOpen}
        onOpenChange={(open) => {
          setCreateOpen(open);
          if (!open) setForm({ name: "", rule: "" });
        }}
        title="新建指纹"
        description={RULE_HINT}
        size="md"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setCreateOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={create.loading}
              disabled={!form.name.trim() || !form.rule.trim()}
              onClick={() => create.run()}
            >
              保存
            </Button>
          </>
        }
      >
        <div className="pw-form">
          <Field label="指纹名称" required>
            <Input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="例如：Shiro" />
          </Field>
          <Field label="识别规则" required hint={RULE_HINT}>
            <Textarea
              mono
              rows={6}
              value={form.rule}
              onChange={(event) => setForm({ ...form, rule: event.target.value })}
              placeholder={'header="rememberMe=deleteMe" || body="org.apache.shiro"'}
            />
          </Field>
        </div>
      </Drawer>

      <Drawer open={detail !== null} onOpenChange={(open) => !open && setDetail(null)} title={detail?.name ?? ""} size="md">
        {detail && (
          <div className="pw-form">
            <Field label="规则原文">
              <Textarea mono rows={6} value={detail.human_rule} readOnly />
            </Field>
            <Field label="更新时间">
              <span className="u-dim">{fmtDate(detail.update_date)}</span>
            </Field>
          </div>
        )}
      </Drawer>

      <Drawer
        open={importOpen}
        onOpenChange={(open) => !open && setImportOpen(false)}
        title="导入指纹"
        description="YAML 文件，格式：name + rule 列表"
        size="sm"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setImportOpen(false)}>取消</Button>
            <Button variant="primary" loading={upload.loading} onClick={() => fileRef.current?.click()}>
              选择文件并导入
            </Button>
          </>
        }
      >
        <div className="pw-form">
          <input
            ref={fileRef}
            type="file"
            accept=".yml,.yaml,.json,.txt"
            hidden
            onChange={(event) => {
              const file = event.target.files?.[0];
              event.target.value = "";
              if (file) upload.run(file);
            }}
          />
          <p className="u-dim" style={{ margin: 0 }}>
            文件内容是列表，每项包含 name 与 rule 两个字段，rule 的写法与新建指纹一致。可与导出文件保持一致直接回传。
          </p>
          {canWrite && (
            <SwitchRow
              label="重复规则时覆盖名称"
              hint="关闭时遇到相同规则会跳过"
              checked={importUpdate}
              onCheckedChange={setImportUpdate}
            />
          )}
          {upload.loading && <p className="u-dim" style={{ margin: 0 }}>正在导入…</p>}
          <Tag>导入完成后会提示新增 / 更新 / 跳过 / 错误的数量</Tag>
        </div>
      </Drawer>

      <ConfirmDialog
        open={askDelete !== null}
        onOpenChange={(open) => !open && setAskDelete(null)}
        title={`删除 ${askDelete?.length ?? 0} 条指纹`}
        danger
        confirmText="删除"
        loading={busy}
        onConfirm={() => {
          if (askDelete?.length) remove.run(askDelete);
        }}
      >
        删除后新的站点识别不再使用这些规则，已识别结果保留。
      </ConfirmDialog>
    </div>
  );
}
