/** 执行预览：把 52 个阶段按分组排开，标出启用 / 自动 / 跳过。 */
import { STAGES, STAGE_GROUP_LABEL, STAGE_GROUP_ORDER } from "../lib/task";
import type { StageState } from "../lib/stageState";

const STATE_LABEL: Record<StageState, string> = { enabled: "启用", disabled: "跳过", auto: "自动" };

export function StagePreview({
  states,
  title = "执行预览",
}: {
  states: Record<string, StageState>;
  title?: string;
}) {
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
      </div>
      {STAGE_GROUP_ORDER.map((group) => (
        <div className="sp__row" key={group}>
          <span className="sp__label">{STAGE_GROUP_LABEL[group]}</span>
          <div className="sp__chips">
            {STAGES.filter((item) => item.group === group).map((item) => {
              const state = states[item.stage] ?? "auto";
              return (
                <span key={item.stage} className={`sp__chip sp__chip--${state}`} title={`${item.stage} · ${STATE_LABEL[state]}`}>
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
