/**
 * 阶段状态的推导。规则与后端 app/services/engine_graph.py 一致：
 *   没有控制开关的阶段恒为自动；有开关的看开关值；开关不在参数里视为自动。
 */
import { STAGES } from "./task";

export type StageState = "enabled" | "disabled" | "auto";

export function stageState(stage: string, option: string | undefined, options: Record<string, unknown>): StageState {
  if (!option) return "auto";
  if (stage === "port_scan_full") {
    // 全端口补扫只在开了端口扫描、且端口类型为全端口或自定义时才会跑
    if (!options.port_scan) return "disabled";
    const type = String(options.port_scan_type ?? "");
    return type === "custom" || type === "full" || type === "all" ? "enabled" : "disabled";
  }
  const value = options[option];
  if (value === undefined || value === null) return "auto";
  return value ? "enabled" : "disabled";
}

/** 由一组开关推导全部阶段的状态 */
export function stageStatesFrom(options: Record<string, unknown>): Record<string, StageState> {
  return Object.fromEntries(STAGES.map((item) => [item.stage, stageState(item.stage, item.option, options)]));
}
