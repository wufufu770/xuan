/** 资产库：全部任务发现的资产，按类型分页签；每个页签的筛选和页码各自记在地址栏里。 */
import { useNavigate, useParams } from "react-router-dom";
import { PageHead, TabNav } from "../ui";
import { ASSET_TABS, type AssetTab } from "../app/nav";
import { useShellTitle } from "../app/Shell";
import { useSummary } from "../app/LiveTasks";
import { useListState } from "../lib/listState";
import {
  CertTable,
  CipTable,
  ClueTable,
  DomainTable,
  FileleakTable,
  IpTable,
  NpocTable,
  ServiceTable,
  SiteTable,
  UrlTable,
} from "./assets/AssetTables";
import { SensitivePanel } from "./assets/SensitivePanel";
import { SupplyPanel } from "./assets/SupplyPanel";

const HINTS: Record<AssetTab, string> = {
  domain: "解析出过的域名及其记录值。泛解析、仅证书匹配等候选记录不计入。",
  site: "识别到的站点。默认只显示有效站点，可用「含噪声站点」查看默认页、404 等。",
  ip: "扫描过的 IP、开放端口、服务版本与归属信息。",
  cert: "采集到的 SSL 证书，可按主体、签发者、备用域名检索。",
  url: "爬虫与目录扫描得到的 URL。",
  fileleak: "目录扫描、历史快照、搜索引擎与框架探测发现的敏感路径。",
  sensitive: "从 URL 与线索中按规则识别出的高风险接口。",
  clue: "WEB Info Hunter 从页面与 JS 中抽取的域名、接口等线索。",
  cip: "解析到同一 C 段的域名统计，用于判断相邻资产。",
  service: "端口扫描与服务识别得到的系统服务明细。",
  npoc: "服务协议识别（python 实现）得到的协议与目标。",
  supply: "供应链反查：按 favicon 哈希、标题或 IP 段在测绘引擎中找同类资产并回流。",
};

export default function Assets() {
  useShellTitle("资产库");
  const { tab } = useParams();
  const current = (ASSET_TABS.some((item) => item.key === tab) ? tab : "domain") as AssetTab;
  const navigate = useNavigate();
  const state = useListState({ urlKey: current });
  const summary = useSummary(60_000);

  const counts: Partial<Record<AssetTab, number>> = summary.data
    ? {
        domain: summary.data.domains,
        site: summary.data.sites,
        ip: summary.data.ips,
        cert: summary.data.certs,
        url: summary.data.urls,
        sensitive: summary.data.sensitive_findings,
        clue: summary.data.wih,
        cip: summary.data.cips,
        service: summary.data.services,
        npoc: summary.data.npoc_services,
      }
    : {};

  return (
    <div className="xl-page">
      <PageHead title="资产库" sub={HINTS[current]} />
      <TabNav
        label="资产类型"
        items={ASSET_TABS.map((item) => ({ key: item.key, label: item.label, count: counts[item.key] }))}
        current={current}
        onPick={(key) => navigate(`/assets/${key}`)}
      />
      {current === "domain" && <DomainTable state={state} />}
      {current === "site" && <SiteTable state={state} />}
      {current === "ip" && <IpTable state={state} />}
      {current === "cert" && <CertTable state={state} />}
      {current === "url" && <UrlTable state={state} />}
      {current === "fileleak" && <FileleakTable state={state} />}
      {current === "sensitive" && <SensitivePanel state={state} />}
      {current === "clue" && <ClueTable state={state} />}
      {current === "cip" && <CipTable state={state} />}
      {current === "service" && <ServiceTable state={state} />}
      {current === "npoc" && <NpocTable state={state} />}
      {current === "supply" && <SupplyPanel />}
    </div>
  );
}
