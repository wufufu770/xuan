/** 平台设置中心：AI 模型接入、平台能力自检、已实现待接入的功能。
 *  通知/会话池等已有独立页面，这里给出指引而不重复实现。 */
import * as React from "react";
import { Link } from "react-router-dom";
import { RefreshCw } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";

import {
  Button,
  Empty,
  PageHead,
  Panel,
  StatusDot,
  Tag,
} from "../ui";
import { useShellTitle } from "../app/Shell";
import { errorMessage, http } from "../lib/api";
import {
  useCapabilities,
  describeMissing,
  type Capability,
} from "../lib/capabilities";
import { AITab } from "./Sources";

function CapabilityRow({ cap }: { cap: Capability }) {
  return (
    <div className="flex items-start gap-2 py-1.5">
      <StatusDot tone={cap.ok ? "jade" : "rose"}>{cap.label}</StatusDot>
      <span className="text-xs text-muted">
        {cap.ok ? "可用" : describeMissing(cap.missing)}
      </span>
    </div>
  );
}

export default function Settings() {
  useShellTitle("平台设置");
  const queryClient = useQueryClient();
  const [rechecking, setRechecking] = React.useState(false);
  const [cooldown, setCooldown] = React.useState(0);
  const caps = useCapabilities();

  // 后端 force 有 60s/worker 节流：窗口内的"重新检测"拿的是缓存，
  // 按钮同步倒计时，避免用户点了没变化还以为坏了
  React.useEffect(() => {
    if (cooldown <= 0) return;
    const timer = setTimeout(() => setCooldown((c) => c - 1), 1000);
    return () => clearTimeout(timer);
  }, [cooldown]);

  async function recheck() {
    setRechecking(true);
    try {
      // force=1 让后端跳过缓存重查一遍（出站探测耗时数秒）
      await queryClient.fetchQuery({
        queryKey: ["capabilities", "force"],
        queryFn: ({ signal }) =>
          http.get<unknown>("/api/capabilities/", { force: 1 }, signal),
      });
      await queryClient.invalidateQueries({ queryKey: ["capabilities"] });
      setCooldown(60);
    } finally {
      setRechecking(false);
    }
  }

  return (
    <div className="page">
      <PageHead
        title="平台设置"
        sub="AI 模型接入、能力自检与功能入口集中管理"
      />

      <Panel title="AI 模型接入">
        <AITab />
      </Panel>

      <Panel
        title="平台能力自检"
        extra={
          <Button size="sm" variant="ghost" onClick={recheck} disabled={rechecking || cooldown > 0}>
            <RefreshCw size={14} className={rechecking ? "animate-spin" : ""} />
            {cooldown > 0 ? `${cooldown}s 后可重新检测` : "重新检测"}
          </Button>
        }
      >
        {caps.isLoading ? (
          <Empty>检测中…</Empty>
        ) : caps.isError ? (
          <Empty>{errorMessage(caps.error, "能力检测失败")}</Empty>
        ) : (
          <div className="grid gap-x-8 md:grid-cols-2">
            {caps.data?.capabilities.map((cap) => (
              <CapabilityRow key={cap.id} cap={cap} />
            ))}
          </div>
        )}
        {caps.data?.checked_at ? (
          <p className="mt-3 text-xs text-muted">
            上次全量检测：{new Date(caps.data.checked_at * 1000).toLocaleString("zh-CN", { hour12: false })}
          </p>
        ) : null}
        <p className="mt-1 text-xs text-muted">
          能力自检覆盖容器内二进制、出站网络、AI 配置与 POC 模板库；建任务页据此置灰不可用的开关。
        </p>
      </Panel>

      <Panel title="已实现待接入的功能">
        {caps.data?.unexposed_backends?.length ? (
          <div className="flex flex-col gap-2">
            {caps.data.unexposed_backends.map((item) => (
              <div key={item.id} className="flex items-center gap-2">
                <Tag>{item.area}</Tag>
                <span className="xl-cell-main">{item.id}</span>
                <span className="text-xs text-muted">{item.note}</span>
              </div>
            ))}
          </div>
        ) : (
          <Empty>无待接入功能</Empty>
        )}
      </Panel>

      <Panel title="相关设置入口">
        <div className="flex flex-wrap gap-2">
          <Link className="xl-btn xl-btn--sm" to="/notify">
            通知设置
          </Link>
          <Link className="xl-btn xl-btn--sm" to="/sessions">
            会话池
          </Link>
          <Link className="xl-btn xl-btn--sm" to="/sources">
            数据源与凭证
          </Link>
        </div>
      </Panel>
    </div>
  );
}
