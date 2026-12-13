/** 品牌印章：朱砂底、墨字，用作侧栏与登录页的标识。 */
export function Seal({ size = 24, className }: { size?: number; className?: string }) {
  return (
    <svg className={className} width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <rect x="0.5" y="0.5" width="31" height="31" rx="5" fill="var(--cinnabar)" />
      <rect x="2.5" y="2.5" width="27" height="27" rx="3.5" fill="none" stroke="rgba(10,11,13,0.3)" strokeWidth="1" />
      <text
        x="16"
        y="23.2"
        textAnchor="middle"
        fontSize="18"
        fontWeight="600"
        fill="#0a0b0d"
        fontFamily="Songti SC, STSong, SimSun, Noto Serif CJK SC, Source Han Serif SC, serif"
      >
        玄
      </text>
    </svg>
  );
}
