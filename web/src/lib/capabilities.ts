/** 平台能力自检（/api/capabilities/）：建任务页据此置灰、设置页据此展示。 */
import { useQuery } from "@tanstack/react-query";

import { http } from "./api";

export interface Capability {
  id: string;
  label: string;
  ok: boolean;
  missing: string[];
}

export interface UnexposedBackend {
  id: string;
  area: string;
  note: string;
}

export interface CapabilitiesView {
  capabilities: Capability[];
  unexposed_backends: UnexposedBackend[];
  checked_at: number;
}

export function useCapabilities() {
  return useQuery({
    queryKey: ["capabilities"],
    queryFn: ({ signal }) => http.get<CapabilitiesView>("/api/capabilities/", {}, signal),
    staleTime: 5 * 60 * 1000,
    refetchOnWindowFocus: false,
  });
}

export function capabilityOf(
  view: CapabilitiesView | undefined,
  id: string,
): Capability | undefined {
  return view?.capabilities.find((cap) => cap.id === id);
}

/** 把后端缺失标记翻成人话：bins:ffuf → 缺二进制 ffuf、egress:* → 出站不可达 */
export function describeMissing(missing: string[]): string {
  return missing
    .map((item) => {
      if (item.startsWith("bins:")) return `缺二进制 ${item.slice(5)}`;
      if (item.startsWith("any:")) return `缺 ${item.slice(4).replace(/\+/g, " / ")}`;
      if (item.startsWith("egress:")) return "出站网络不可达";
      if (item.startsWith("ai:")) return item.slice(3);
      if (item.startsWith("poc_library:")) return item.slice(12);
      return item;
    })
    .join("；");
}
