/** 执行预览：把 52 个阶段按分组排开，标出启用 / 自动 / 跳过。 */
import { STAGES, STAGE_GROUP_LABEL, STAGE_GROUP_ORDER } from "../lib/task";
import type { StageState } from "../lib/stageState";

const STATE_LABEL: Record<StageState, string> = { enabled: "启用", disabled: "跳过", auto: "自动" };

export function StagePreview({
  states,
  title = "执行预览",
  gatedStages = [],
}: {
  states: Record<string, StageState>;
  title?: string;
  /** 因能力依赖缺失被门控翻灰的阶段名：图例单独计数，chip 说明原因 */
  gatedStages?: string[];
}) {
  const gated = new Set(gatedStages);
  const counts: Record<StageState, number> = { enabled: 0, disabled: 0, auto: 0 };
  for (const item of STAGES) counts[states[item.stage] ?? "auto"] += 1;

  return (
    <div className="sp">
      <div className="sp__head">
        <span>{title}</span>
        <span className="sp__sum">
          {STAGE_GROUP_ORDER.length} 组 · {STAGES.length} 阶段
        </span>
      </div>
      <div className="sp__legend">
        <span className="sp__chip sp__chip--enabled">启用 {counts.enabled}</span>
        <span className="sp__chip sp__chip--auto">自动 {counts.auto}</span>
        <span className="sp__chip sp__chip--disabled">跳过 {counts.disabled}</span>
        {gated.size > 0 && <span className="sp__chip sp__chip--disabled">依赖缺失 {gated.size}</span>}
      </div>
      {STAGE_GROUP_ORDER.map((group) => (
        <div className="sp__row" key={group}>
          <span className="sp__label">{STAGE_GROUP_LABEL[group]}</span>
          <div className="sp__chips">
            {STAGES.filter((item) => item.group === group).map((item) => {
              const state = states[item.stage] ?? "auto";
              const isGated = gated.has(item.name);
              const reason = isGated ? `${item.stage} · 依赖缺失，已跳过` : `${item.stage} · ${STATE_LABEL[state]}`;
              return (
                <span key={item.stage} className={`sp__chip sp__chip--${state}`} title={reason}>
                  {item.name}
                </span>
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );
}
