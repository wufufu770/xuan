/** 资产分组：按域名或 IP 维护扫描范围，任务下发时落在范围内才算合规。 */
import * as React from "react";
import { X } from "lucide-react";
import { http } from "../lib/api";
import { useAction, useInvalidate, useList } from "../lib/query";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { ScopeItem } from "../lib/types";
import {
  Button,
  ConfirmDialog,
  Drawer,
  Field,
  Input,
  PageHead,
  Segmented,
  Tag,
  Textarea,
} from "../ui";

/** 每个分组卡片顶部的资产计数（site/domain/ip 按 scope_id 统计） */
function ScopeCounts({ scopeId }: { scopeId: string }) {
  const site = useList<{ _id: string }>("/api/asset_site/", { page: 1, size: 1, filter: { scope_id: scopeId } });
  const domain = useList<{ _id: string }>("/api/asset_domain/", { page: 1, size: 1, filter: { scope_id: scopeId } });
  const ip = useList<{ _id: string }>("/api/asset_ip/", { page: 1, size: 1, filter: { scope_id: scopeId } });
  const cell = (label: string, total: number) => (
    <div className="scope-count" key={label}>
      <span className="scope-count__num">{total}</span>
      <span>{label}</span>
    </div>
  );
  return (
    <div className="scope-counts">
      {cell("域名", domain.total)}
      {cell("站点", site.total)}
      {cell("IP", ip.total)}
    </div>
  );
}

function ScopeCard({
  item,
  canWrite,
  onRemoveScope,
  onDeleteGroup,
}: {
  item: ScopeItem;
  canWrite: boolean;
  onRemoveScope: (item: ScopeItem, scope: string) => void;
  onDeleteGroup: (item: ScopeItem) => void;
}) {
  const [draft, setDraft] = React.useState("");
  const invalidate = useInvalidate();
  const isDomainType = item.scope_type !== "ip";

  const add = useAction(async (value: string) => {
    return await http.post("/api/asset_scope/add/", { scope_id: item._id, scope: value });
  }, {
    success: "已加入分组",
    error: "添加失败",
    onSuccess: () => {
      setDraft("");
      void invalidate("/api/asset_scope/");
    },
  });

  const submit = () => {
    const value = draft.trim();
    if (!value) return;
    add.run(value);
  };

  return (
    <div className="scope-card">
      <div className="scope-card__head">
        <span className="scope-card__name" title={item.name}>
          {item.name}
        </span>
        <Tag>{isDomainType ? "域名" : "IP"}</Tag>
        <span className="u-grow" />
        {canWrite && (
          <button className="scope-card__del" onClick={() => onDeleteGroup(item)}>
            删除分组
          </button>
        )}
      </div>

      <div className="scope-card__chips">
        {(item.scope_array ?? []).map((scope) => (
          <span className="xl-tag scope-chip" key={scope}>
            <span className="u-truncate">{scope}</span>
            {canWrite && (
              <button
                className="scope-chip__x"
                aria-label={`移除 ${scope}`}
                onClick={() => onRemoveScope(item, scope)}
              >
                <X size={11} strokeWidth={2.2} />
              </button>
            )}
          </span>
        ))}
        {(item.scope_array ?? []).length === 0 && <span className="u-dim">还没有范围</span>}
      </div>

      {(item.black_scope_array ?? []).length > 0 && (
        <div className="scope-card__chips scope-card__chips--black">
          <span className="scope-card__label">黑名单</span>
          {item.black_scope_array.map((scope) => (
            <span className="xl-tag xl-tag--dim" key={scope}>
              {scope}
            </span>
          ))}
        </div>
      )}

      <ScopeCounts scopeId={item._id} />

      {canWrite && (
        <div className="scope-card__add">
          <Input
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") submit();
            }}
            placeholder={isDomainType ? "输入域名，如 example.com" : "输入 IP / 网段，如 192.168.1.0/24"}
            disabled={add.loading}
          />
          <Button size="sm" variant="ghost" loading={add.loading} onClick={submit} disabled={!draft.trim()}>
            追加
          </Button>
        </div>
      )}
    </div>
  );
}

const EMPTY_FORM = { name: "", scope_type: "domain" as "domain" | "ip", scope: "", black_scope: "" };

export default function Scopes() {
  useShellTitle("资产分组");
  const invalidate = useInvalidate();
  const { isAdmin } = useAuth();
  const canWrite = isAdmin;

  const list = useList<ScopeItem>("/api/asset_scope/", { page: 1, size: 200, filter: {} });

  const [createOpen, setCreateOpen] = React.useState(false);
  const [form, setForm] = React.useState(EMPTY_FORM);
  const [confirm, setConfirm] = React.useState<null | { kind: "group"; item: ScopeItem } | { kind: "scope"; item: ScopeItem; scope: string }>(null);

  const create = useAction(async () => {
    return await http.post("/api/asset_scope/", form);
  }, {
    success: "分组已创建",
    error: "创建失败",
    onSuccess: () => {
      setCreateOpen(false);
      setForm(EMPTY_FORM);
      void invalidate("/api/asset_scope/");
    },
  });

  const removeGroup = useAction(async (scopeId: string) => {
    return await http.post("/api/asset_scope/delete/", { scope_id: [scopeId] });
  }, {
    success: "分组已删除",
    error: "删除失败",
    onSuccess: () => {
      setConfirm(null);
      void invalidate("/api/asset_scope/");
    },
  });

  const removeScope = useAction(async (payload: { scope_id: string; scope: string }) => {
    return await http.get("/api/asset_scope/delete/", { scope_id: payload.scope_id, scope: payload.scope });
  }, {
    success: "已从分组移除",
    error: "移除失败",
    onSuccess: () => {
      setConfirm(null);
      void invalidate("/api/asset_scope/");
    },
  });

  const busy = create.loading || removeGroup.loading || removeScope.loading;
  const items = list.items;

  return (
    <div className="xl-page">
      <PageHead
        title="资产分组"
        sub="按域名或 IP 维护扫描范围。任务目标落在分组范围内，才能把发现同步回分组资产库。"
        actions={
          canWrite ? (
            <Button variant="primary" onClick={() => setCreateOpen(true)}>
              新建分组
            </Button>
          ) : undefined
        }
      />

      {list.error ? (
        <div className="xl-error">分组加载失败，请稍后重试。</div>
      ) : list.isLoading ? (
        <div className="scope-grid">
          {Array.from({ length: 3 }, (_, index) => (
            <div className="scope-card" key={index}>
              <span className="xl-skeleton" style={{ width: "30%", height: 16 }} />
              <span className="xl-skeleton" style={{ width: "70%", height: 14 }} />
              <span className="xl-skeleton" style={{ width: "55%", height: 14 }} />
            </div>
          ))}
        </div>
      ) : items.length === 0 ? (
        <div className="scope-grid">
          <div className="scope-card u-dim">还没有分组，点击右上角「新建分组」开始。</div>
        </div>
      ) : (
        <div className="scope-grid">
          {items.map((item) => (
            <ScopeCard
              key={item._id}
              item={item}
              canWrite={canWrite}
              onRemoveScope={(scopeItem, scope) => setConfirm({ kind: "scope", item: scopeItem, scope })}
              onDeleteGroup={(scopeItem) => setConfirm({ kind: "group", item: scopeItem })}
            />
          ))}
        </div>
      )}

      <Drawer
        open={createOpen}
        onOpenChange={(open) => {
          setCreateOpen(open);
          if (!open) setForm(EMPTY_FORM);
        }}
        title="新建分组"
        description="范围按逗号或空白分隔"
        size="md"
        footer={
          <>
            <span className="u-grow" />
            <Button onClick={() => setCreateOpen(false)}>取消</Button>
            <Button
              variant="primary"
              loading={create.loading}
              disabled={!form.name.trim() || !form.scope.trim()}
              onClick={() => create.run()}
            >
              创建
            </Button>
          </>
        }
      >
        <div className="pw-form">
          <Field label="分组名称" required>
            <Input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="例如：集团门户" />
          </Field>
          <Field label="范围类型">
            <Segmented
              value={form.scope_type}
              options={[
                { key: "domain", label: "域名" },
                { key: "ip", label: "IP / 网段" },
              ]}
              onChange={(value) => setForm({ ...form, scope_type: value })}
            />
          </Field>
          <Field
            label="资产范围"
            required
            hint={form.scope_type === "domain" ? "例如：example.com、*.example.com" : "例如：192.168.1.0/24、10.0.0.1-10.0.0.20"}
          >
            <Textarea
              value={form.scope}
              onChange={(event) => setForm({ ...form, scope: event.target.value })}
              rows={5}
              placeholder={"example.com\nadmin.example.com"}
            />
          </Field>
          <Field label="黑名单" hint="命中的范围不会被执行，选填">
            <Textarea
              value={form.black_scope}
              onChange={(event) => setForm({ ...form, black_scope: event.target.value })}
              rows={3}
              placeholder="vpn.example.com"
            />
          </Field>
        </div>
      </Drawer>

      <ConfirmDialog
        open={confirm !== null}
        onOpenChange={(open) => {
          if (!open) setConfirm(null);
        }}
        title={confirm?.kind === "group" ? `删除分组「${confirm.item.name}」` : "移除范围"}
        danger={confirm?.kind === "group"}
        confirmText={confirm?.kind === "group" ? "删除" : "移除"}
        loading={busy}
        onConfirm={() => {
          if (!confirm) return;
          if (confirm.kind === "group") removeGroup.run(confirm.item._id);
          else removeScope.run({ scope_id: confirm.item._id, scope: confirm.scope });
        }}
      >
        {confirm?.kind === "group"
          ? "会一并删除分组已同步的资产与关联的计划任务，任务数据不受影响。"
          : confirm
            ? `将「${confirm.scope}」从分组移除，已同步的资产保留。`
            : null}
      </ConfirmDialog>
    </div>
  );
}
