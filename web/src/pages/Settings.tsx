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
import { useCapabilities, type Capability } from "../lib/capabilities";
import { AITab } from "./Sources";

function missingText(missing: string[]): string {
  return missing
    .map((item) => {
      if (item.startsWith("bins:")) return `缺二进制 ${item.slice(5)}`;
      if (item.startsWith("any:")) return `缺 ${item.slice(4).replace("+", " / ")}`;
      if (item.startsWith("egress:")) return "出站网络不可达";
      if (item.startsWith("ai:")) return item.slice(3);
      if (item.startsWith("poc_library:")) return item.slice(12);
      return item;
    })
    .join("；");
}

function CapabilityRow({ cap }: { cap: Capability }) {
  return (
    <div className="flex items-start gap-2 py-1.5">
      <StatusDot tone={cap.ok ? "jade" : "rose"}>{cap.label}</StatusDot>
      <span className="text-xs text-muted">
        {cap.ok ? "可用" : missingText(cap.missing)}
      </span>
    </div>
  );
}

export default function Settings() {
  useShellTitle("平台设置");
  const queryClient = useQueryClient();
  const [rechecking, setRechecking] = React.useState(false);
  const caps = useCapabilities();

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
          <Button size="sm" variant="ghost" onClick={recheck} disabled={rechecking}>
            <RefreshCw size={14} className={rechecking ? "animate-spin" : ""} />
            重新检测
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
        <p className="mt-3 text-xs text-muted">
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
