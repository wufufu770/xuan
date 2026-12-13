/** 通知设置：钉钉 / 飞书 / 企业微信 / Webhook / 邮箱五个渠道，读写 config.yaml。
 *  GET 返回掩码值；保存时敏感值留空表示保持原值。 */
import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { RefreshCw, Trash2 } from "lucide-react";

import {
  Button,
  ConfirmDialog,
  Drawer,
  Field,
  Input,
  PageHead,
  StatusDot,
  Tag,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { useAuth } from "../app/auth";
import { http } from "../lib/api";
import { useAction, useInvalidate } from "../lib/query";
import type { NotifyChannel, NotifyView } from "../lib/types";

/** 与后端 routes/notify_config.py 的 CHANNELS 对齐：fields 的 label 是接口回显与提交的键 */
const CHANNELS: Array<{
  key: string;
  name: string;
  hint: string;
  fields: Array<{ label: string; sensitive: boolean }>;
}> = [
  {
    key: "dingding",
    name: "钉钉",
    hint: "群机器人 AccessToken + 加签 Secret",
    fields: [
      { label: "AccessToken", sensitive: true },
      { label: "加签 Secret", sensitive: true },
    ],
  },
  {
    key: "feishu",
    name: "飞书",
    hint: "群机器人 Webhook 地址 + 加签 Secret",
    fields: [
      { label: "Webhook 地址", sensitive: true },
      { label: "加签 Secret", sensitive: true },
    ],
  },
  {
    key: "wxwork",
    name: "企业微信",
    hint: "群机器人 Webhook 地址",
    fields: [{ label: "Webhook 地址", sensitive: true }],
  },
  {
    key: "webhook",
    name: "Webhook",
    hint: "通用 HTTP 回调，任务结束后回调 JSON",
    fields: [
      { label: "URL", sensitive: true },
      { label: "Token", sensitive: true },
    ],
  },
  {
    key: "email",
    name: "邮箱",
    hint: "SMTP 发信，任务结束时发给收件人",
    fields: [
      { label: "SMTP 服务器", sensitive: false },
      { label: "端口", sensitive: false },
      { label: "账号", sensitive: false },
      { label: "密码", sensitive: true },
      { label: "收件人", sensitive: false },
    ],
  },
];

function ChannelCard({ channelKey, name, hint, fields }: {
  channelKey: string;
  name: string;
  hint: string;
  fields: Array<{ label: string; sensitive: boolean }>;
}) {
  const invalidate = useInvalidate();
  const { canWrite } = useAuth();
  const [editOpen, setEditOpen] = React.useState(false);
  const [draft, setDraft] = React.useState<Record<string, string>>({});
  const [askClear, setAskClear] = React.useState(false);

  const view = useQuery({
    queryKey: ["notify"],
    queryFn: ({ signal }) => http.get<NotifyView>("/api/notify_config/", {}, signal),
    refetchOnWindowFocus: false,
  });
  const channel: NotifyChannel = view.data?.[channelKey as keyof NotifyView] ?? { configured: false, values: {} };

  const save = useAction(async () => {
    const payload = {
      channel: channelKey,
      fields: Object.fromEntries(Object.entries(draft).filter(([, value]) => value.trim() !== "")),
    };
    return await http.post("/api/notify_config/", payload);
  }, {
    success: "已保存",
    error: "保存失败",
    onSuccess: () => {
      setEditOpen(false);
      void invalidate();
    },
  });

  const clear = useAction(
    () => http.post("/api/notify_config/", { channel: channelKey, fields: {}, clear: true }),
    {
      success: "已清除",
      error: "清除失败",
      onSuccess: () => {
        setAskClear(false);
        void invalidate();
      },
    },
  );

  return (
    <div className="src-card">
      <div className="scope-card__head">
        <StatusDot tone={channel.configured ? "jade" : "dim"}>
          {channel.configured ? "已配置" : "未配置"}
        </StatusDot>
        <span className="scope-card__name">{name}</span>
      </div>
      <p className="src-card__hint">{hint}</p>
      <div className="src-card__fields">
        {fields.map((field) => (
          <div key={field.label} className="src-card__field">
            <span className="scope-card__label">{field.label}</span>
            <span className="u-mono u-truncate">{channel.values[field.label] || "—"}</span>
          </div>
        ))}
      </div>
      {canWrite && (
        <div className="src-card__actions">
          <Button
            size="sm"
            onClick={() => {
              setDraft({});
              setEditOpen(true);
            }}
          >
            {channel.configured ? "修改" : "配置"}
          </Button>
          {channel.configured && (
            <Button size="sm" variant="ghost" onClick={() => setAskClear(true)}>
              <Trash2 size={13} /> 清除
            </Button>
          )}
        </div>
      )}

      <Drawer
        open={editOpen}
        onOpenChange={(open) => !open && setEditOpen(false)}
        title={`配置 ${name} 通知`}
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
          {fields.map((field) => (
            <Field
              key={field.label}
              label={field.label}
              hint={channel.values[field.label] ? `当前：${channel.values[field.label]}` : undefined}
            >
              <Input
                type={field.sensitive ? "password" : "text"}
                autoComplete="off"
                value={draft[field.label] ?? ""}
                placeholder={channel.values[field.label] || "未配置"}
                onChange={(event) => setDraft({ ...draft, [field.label]: event.target.value })}
              />
            </Field>
          ))}
          <Tag>保存后立即生效，任务结束时的通知会用新配置</Tag>
        </div>
      </Drawer>

      <ConfirmDialog
        open={askClear}
        onOpenChange={(open) => !open && setAskClear(false)}
        title={`清除 ${name} 配置`}
        danger
        confirmText="清除"
        loading={clear.loading}
        onConfirm={() => clear.run()}
      >
        清除后该渠道不再发送通知。
      </ConfirmDialog>
    </div>
  );
}

export default function Notify() {
  useShellTitle("通知设置");
  const invalidate = useInvalidate();

  return (
    <div className="xl-page">
      <PageHead
        title="通知设置"
        sub="任务完成、异常或重大发现时推送通知。敏感值只显示掩码。"
        actions={
          <Button icon aria-label="刷新" onClick={() => void invalidate()}>
            <RefreshCw size={14} />
          </Button>
        }
      />
      <div className="src-grid">
        {CHANNELS.map(({ key, name, hint, fields }) => (
          <ChannelCard key={key} channelKey={key} name={name} hint={hint} fields={fields} />
        ))}
      </div>
    </div>
  );
}
