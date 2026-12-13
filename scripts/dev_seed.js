// 开发栈模拟数据。只在本地开发栈使用：
//   - 域名全部在 .example 之下，IP 全部是 192.0.2.0/24、198.51.100.0/24、203.0.113.0/24 和私网段，不可路由；
//   - 所有文档带 seed: true，可重复执行（先清掉上一批）；
//   - 随机数是确定性的，每次造出来的数据一样，方便对照截图。
//
// 用法见 scripts/dev_seed.sh。

// mongosh 惯用法：切换到 arl 库（URI 里已带库名时是空操作）
db = db.getSiblingDB("arl");

let state = 20261212;
function rnd() {
  state = (state * 1103515245 + 12345) % 2147483648;
  return state / 2147483648;
}
const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
const int = (a, b) => a + Math.floor(rnd() * (b - a + 1));
const chance = (p) => rnd() < p;

const pad = (n) => String(n).padStart(2, "0");
function clock(date) {
  return (
    date.getFullYear() + "-" + pad(date.getMonth() + 1) + "-" + pad(date.getDate()) +
    " " + pad(date.getHours()) + ":" + pad(date.getMinutes()) + ":" + pad(date.getSeconds())
  );
}
// 指定时间点的 ObjectId，任务时间线和 _id 保持一致
function oidAt(date) {
  let tail = "";
  for (let i = 0; i < 16; i += 1) tail += Math.floor(rnd() * 16).toString(16);
  return new ObjectId(Math.floor(date.getTime() / 1000).toString(16).padStart(8, "0") + tail);
}
// FNV-1a：wih.fnv_hash 是库里的唯一键，种子自己算一份
function fnv1a(text) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = (hash * 16777619) >>> 0;
  }
  return hash.toString(16);
}

const now = new Date();
const daysAgo = (days, hours) => new Date(now.getTime() - days * 86400000 - (hours || 0) * 3600000);

for (const name of ["task", "task_stage", "domain", "site", "ip", "cert", "url", "fileleak", "wih", "fingerprint", "stat_finger", "asset_scope", "policy", "task_schedule"]) {
  db.getCollection(name).deleteMany({ seed: true });
}

/* -------------------------------------------------- 资产分组与策略 */

const scopes = [
  { name: "集团门户", scope_type: "domain", scope_array: ["demo-corp.example", "demo-shop.example"] },
  { name: "测试环境", scope_type: "domain", scope_array: ["stage.demo-corp.example"] },
  { name: "办公网", scope_type: "ip", scope_array: ["10.20.0.0/16", "172.16.8.0/24"] },
].map((item) => {
  const date = daysAgo(int(20, 40));
  return Object.assign(
    { _id: oidAt(date), seed: true, black_scope: "", black_scope_array: [], scope: item.scope_array.join(",") },
    item,
  );
});
db.asset_scope.insertMany(scopes);

function policy(over) {
  return {
    domain_config: { domain_brute: true, domain_brute_type: "big", alt_dns: true, arl_search: true, dns_query_plugin: false, wayback_backtrack: false, bface_discover: false, bing_deep: false, findvhost: false, shadow_asset: false },
    ip_config: { port_scan: true, port_scan_type: "test", service_detection: false, os_detection: false, ssl_cert: false, skip_scan_cdn_ip: true, port_custom: "80,443", host_timeout_type: "default", host_timeout: 900, port_parallelism: 32, port_min_rate: 60, exclude_ports: "" },
    site_config: { site_identify: false, site_capture: false, search_engines: false, site_spider: false, web_info_hunter: false, js_deep: false, framework_probe: false, ai_judge: false },
    file_leak: false,
    npoc_service_detection: false,
    scope_config: { scope_id: "" },
  };
}
const policies = [
  { name: "标准摸排", desc: "默认策略：域名爆破加常见端口，识别站点", policy: policy() },
  { name: "仅域名发现", desc: "只做子域收集，不碰端口和站点", policy: Object.assign(policy(), { ip_config: Object.assign(policy().ip_config, { port_scan: false }) }) },
  {
    name: "全量采集",
    desc: "站点爬虫、截图、目录扫描全开，适合重点系统",
    policy: Object.assign(policy(), {
      domain_config: Object.assign(policy().domain_config, { dns_query_plugin: true, wayback_backtrack: true, bing_deep: true, findvhost: true }),
      ip_config: Object.assign(policy().ip_config, { port_scan_type: "top1000", service_detection: true, ssl_cert: true }),
      site_config: { site_identify: true, site_capture: true, search_engines: true, site_spider: true, web_info_hunter: true, js_deep: true, framework_probe: true, ai_judge: true },
      file_leak: true,
      npoc_service_detection: true,
      scope_config: { scope_id: scopes[0]._id.toString() },
    }),
  },
  { name: "门户巡检", desc: "", policy: Object.assign(policy(), { site_config: Object.assign(policy().site_config, { site_identify: true }), file_leak: true }) },
].map((item) => {
  const date = daysAgo(int(10, 30));
  return Object.assign({ _id: oidAt(date), seed: true, update_date: clock(date), desc: item.desc || null }, item);
});
db.policy.insertMany(policies);

/* -------------------------------------------------- 任务 */

const PROJECTS = [
  ["某集团资产摸排", "demo-corp.example"],
  ["门户网站季度巡检", "demo-corp.example"],
  ["电商系统专项", "demo-shop.example"],
  ["测试环境例行扫描", "stage.demo-corp.example"],
  ["办公网梳理", "10.20.0.0/16"],
  ["历史资产复核", "demo-shop.example"],
  ["移动端业务盘点", "demo-corp.example"],
  ["新增资产确认", "198.51.100.0/24"],
];
const STAGE_ORDER = [
  "domain_brute", "dns_query_plugin", "arl_search", "search_engines", "dns_auxiliary", "alt_dns", "cert_candidate_verify",
  "asset_seed_probe", "known_service_seed", "asset_seed_prefill", "port_scan", "port_scan_top1000", "ssl_cert_top1000",
  "port_scan_full", "ssl_cert_full", "ssl_cert", "save_ip_info", "find_site", "fetch_site", "site_capture", "site_spider",
  "runtime_artifact", "web_info_hunter", "site_spider_domain_update", "wih_domain_update", "entry_feedback_spider",
  "entry_feedback_runtime_artifact", "entry_feedback_wih", "entry_feedback_domain_update", "post_dns_feedback",
  "post_dns_feedback_domain_update", "discovery_delta", "discovery_delta_port_scan", "discovery_delta_port_scan_top1000",
  "discovery_delta_port_scan_full", "discovery_delta_ssl", "discovery_delta_fetch_site", "discovery_delta_spider",
  "discovery_delta_runtime_artifact", "discovery_delta_wih", "discovery_delta_domain_update", "bface_discover",
  "npoc_service_detection", "file_leak", "wayback_backtrack", "bing_deep", "js_deep", "framework_probe", "shadow_tag",
  "ai_judge", "findvhost", "common_run",
];
const SKIPPED = ["dns_query_plugin", "search_engines", "wayback_backtrack", "bing_deep", "bface_discover", "npoc_service_detection"];

const tasks = [];
for (let i = 0; i < 34; i += 1) {
  const [project, target] = PROJECTS[i % PROJECTS.length];
  const ipTask = target.indexOf("/") > 0;
  const recent = i < 5;
  const start = daysAgo(recent ? 0 : int(1, 34), recent ? int(0, 5) : int(0, 20));
  const minutes = ipTask ? int(8, 40) : int(12, 110);
  const end = new Date(start.getTime() + minutes * 60000);
  let status = "done";
  if (!recent) {
    if (i % 7 === 3) status = "stop";
    if (i % 11 === 5) status = "error";
  } else if (i === 0) status = "site_spider";
  else if (i === 1) status = "port_scan";
  else if (i === 2) status = "domain_brute";
  else if (i === 3) status = "file_leak";
  else status = "waiting";

  const name = i === 9 || i === 23 ? "重新运行-" + project : project;
  const record = {
    _id: oidAt(start),
    seed: true,
    name: name,
    target: target,
    start_time: clock(start),
    end_time: status === "done" || status === "stop" || status === "error" ? clock(end) : "-",
    status: status,
    type: ipTask ? "ip" : "domain",
    task_tag: "task",
    celery_id: "seed-" + i,
    service: [],
    options: {
      domain_brute: !ipTask,
      domain_brute_type: "big",
      port_scan: true,
      port_scan_type: pick(["test", "test", "top1000"]),
      site_identify: true,
      file_leak: chance(0.3),
      ssl_cert: chance(0.4),
      policy_name: pick(policies).name,
    },
    statistic: {
      site_cnt: int(6, 180), domain_cnt: int(20, 620), ip_cnt: int(2, 64), cert_cnt: int(0, 40),
      service_cnt: int(3, 90), fileleak_cnt: int(0, 24), url_cnt: int(40, 2400), wih_cnt: int(4, 210),
    },
    workflow_phase: status === "waiting" ? "light_queued" : status === "done" ? "complete" : "heavy_full_running",
  };
  if (status === "stop") {
    record.stop_reason = chance(0.5) ? "api_stop" : "manual";
    record.stop_source = "api";
  }
  if (status === "error") record.workflow_error = "worker 内存超限，阶段被中断";
  if (!ipTask && (status === "done") && chance(0.3)) {
    record.sync_status = chance(0.8) ? "default" : "error";
    record.sync_scope_id = scopes[0]._id.toString();
    if (record.sync_status === "error") record.sync_error = "任务目标不在资产组中";
  }
  tasks.push(record);
}
db.task.insertMany(tasks);

/* -------------------------------------------------- 阶段记录 */

const stages = [];
for (const task of tasks) {
  const running = ["waiting", "done", "stop", "error"].indexOf(task.status) < 0;
  const finished = ["done", "stop", "error"].indexOf(task.status) >= 0;
  if (!running && !finished) continue;
  const start = new Date(task.start_time.replace(" ", "T"));
  let cursor = start.getTime();
  const offset = int(0, 5);
  STAGE_ORDER.forEach((stage, index) => {
    if (SKIPPED.indexOf(stage) >= 0 && chance(0.8)) return;
    const ipTask = task.type === "ip";
    if (ipTask && ["domain_brute", "alt_dns", "arl_search", "dns_auxiliary", "site_spider_domain_update", "wih_domain_update"].indexOf(stage) >= 0) return;
    const elapsed = stage === "port_scan" ? int(40, 400) : int(1, 90);
    const at = new Date(cursor);
    cursor += elapsed * 1000 + 800;
    const runningIndex = running ? int(6, 30) : 99;
    let status = "done";
    if (running && index > runningIndex) return;
    if (running && index === runningIndex) status = "running";
    else if (task.status === "stop" && index > offset + 12) return;
    else if (task.status === "stop" && index === offset + 12) status = "stop";
    else if (task.status === "error" && index === 20) status = "error";
    else if (chance(0.08)) status = "done_with_warnings";
    else if (chance(0.04)) status = "partial";
    const input = int(4, 900);
    const record = {
      // 引擎里 task_stage.task_id 存的是字符串
      task_id: task._id.toString(),
      seed: true,
      stage: stage,
      status: status,
      start_time: clock(at),
      first_start_time: clock(at),
      end_time: status === "running" ? "-" : clock(new Date(at.getTime() + elapsed * 1000)),
      updated_at: clock(at),
      elapsed: status === "running" ? int(1, 40) : elapsed,
      run_count: 1,
      input_count: input,
      output_count: Math.max(0, input - int(0, Math.floor(input * 0.7))),
      filtered_count: int(0, 60),
      error_count: status === "error" ? int(1, 9) : 0,
    };
    if (status === "error") record.error = "nmap 进程异常退出 (returncode=-9)";
    if (status === "done_with_warnings") record.warning = "部分目标超时，已跳过";
    if (status === "partial") record.partial_reason = "3 个源返回限流";
    stages.push(record);
  });
}
db.task_stage.insertMany(stages);

/* -------------------------------------------------- 资产 */

const doneTasks = tasks.filter((t) => t.status === "done");
const domainTasks = doneTasks.filter((t) => t.type === "domain");
// 资产集合的 task_id 与引擎一致，存字符串
const taskFor = () => pick(doneTasks)._id.toString();
const at = () => clock(daysAgo(int(0, 30), int(0, 20)));

const SUBS = "www mail oa vpn api static img dev test git jenkins zabbix hr crm erp pay shop m app admin sso auth ws ftp kb wiki blog bbs help support download upload file doc demo pre beta release proxy gateway monitor log kibana grafana mq cache mq2 node1 node2 gitlab harbor nexus wiki2 hr2 hr3 meeting room video live open game wx mini program data report bi etl ehr finance contract seal flow workflow mail2 ex pop3 imap smtp cdn img2 video2 map search news www2 portal home i u id account passport center console manage backend dashboard status health ping".split(" ");
const BASES = ["demo-corp.example", "demo-shop.example", "stage.demo-corp.example"];
const PUBLIC_IPS = [];
for (let i = 1; i <= 110; i += 1) PUBLIC_IPS.push("192.0.2." + i);
for (let i = 1; i <= 60; i += 1) PUBLIC_IPS.push("198.51.100." + i);
const PRIVATE_IPS = [];
for (let i = 1; i <= 80; i += 1) PRIVATE_IPS.push("10.20." + int(0, 8) + "." + i);

const domains = [];
const seen = new Set();
for (let i = 0; i < 420; i += 1) {
  const base = pick(BASES);
  let host = pick(SUBS) + (chance(0.2) ? String(int(1, 3)) : "");
  if (base.indexOf("stage.") === 0) host = pick(["www", "api", "admin", "static", "dev", "test"]);
  const domain = host + "." + base;
  if (seen.has(domain)) continue;
  seen.add(domain);
  const ip = pick(PUBLIC_IPS);
  const cdn = chance(0.14);
  const record = {
    _id: oidAt(daysAgo(int(0, 30))),
    seed: true,
    domain: domain,
    record: cdn ? host + ".cdn.example-edge.example" : ip,
    ips: cdn ? [pick(PUBLIC_IPS), pick(PUBLIC_IPS)] : [ip],
    type: cdn ? "CNAME" : chance(0.06) ? "UNKNOWN" : "A",
    fld: base,
    source: pick(["domain_brute", "domain_brute", "arl_search", "cert_query_active_verify", "site_spider"]),
    sources: ["domain_brute", "arl_search"],
    task_id: taskFor(),
    save_date: at(),
    update_date: at(),
  };
  if (cdn) record.cdn_name = pick(["阿里云 CDN", "腾讯云 CDN", "Cloudflare"]);
  if (!cdn && record.type === "A") record.resolve_status = "resolved";
  if (chance(0.1)) record.waf_name = pick(["阿里云 WAF", "腾讯云 WAF", "长亭雷池"]);
  if (chance(0.35)) record.scope_id = scopes[base === "demo-shop.example" ? 0 : base.indexOf("stage.") === 0 ? 1 : 0]._id.toString();
  domains.push(record);
}
db.domain.insertMany(domains);

const TITLES = ["某集团 - 首页", "OA 协同办公系统", "统一身份认证平台", "商城 - 首页", "运营管理后台", "数据大屏", "Welcome to nginx!", "404 Not Found", "Apache Tomcat/8.5.93", "接口文档", "Swagger UI", "Druid Stat Index", "Jenkins", "GitLab", "Grafana", "Kibana", "Zabbix", "视频会议", "在线客服", "员工自助平台", "报表中心", "测试环境登录页", "i Webrtc 管理台"];
const SERVERS = ["nginx/1.24.0", "nginx/1.18.0", "Apache/2.4.62 (Unix)", "Microsoft-IIS/10.0", "Tengine/2.3.3", "openresty/1.21.4.1", ""];
const FINGERS = ["Nginx", "Apache", "jQuery", "Vue.js", "React", "Spring Boot", "Shiro", "Tomcat", "WordPress", "Bootstrap", "Element-ui", "ECharts", "Druid", "Swagger", "PHP", "ASP.NET", "Express", "Webpack", "TypeScript", "Ant Design"];
const NOISE_TITLES = ["Welcome to nginx!", "404 Not Found", "默认页面", "页面不存在", "Welcome to openresty!"];

const sites = [];
const siteSeen = new Set();
for (let i = 0; i < 260; i += 1) {
  const source = domains[int(0, domains.length - 1)];
  const https = chance(0.3);
  const ip = pick(PUBLIC_IPS);
  const noise = chance(0.12);
  const fingers = [];
  for (let k = 0; k < int(0, 4); k += 1) {
    const name = pick(FINGERS);
    if (fingers.every((f) => f.name !== name)) fingers.push({ name: name, confidence: pick(["high", "medium"]) });
  }
  const status = noise ? pick([404, 403, 200]) : pick([200, 200, 200, 200, 301, 302, 403, 500]);
  const record = {
    _id: oidAt(daysAgo(int(0, 30))),
    seed: true,
    site: "http" + (https ? "s" : "") + "://" + source.domain + (https ? ":443" : chance(0.2) ? ":8080" : ":80"),
    hostname: source.domain,
    title: noise ? pick(NOISE_TITLES) : pick(TITLES),
    status: status,
    ip: ip,
    http_server: pick(SERVERS),
    finger: fingers,
    favicon: { hash: String(int(1, 2000000000)), url: "" },
    tag: chance(0.1) ? ["重点系统"] : [],
    task_id: source.task_id,
    source: "site_identify",
    sources: ["site_identify"],
    save_date: at(),
    update_date: at(),
  };
  // 引擎对每条站点都写 canonical_site（唯一键），噪声站点靠质量字段隐藏
  record.canonical_site = record.site;
  if (noise) {
    record.quality_state = "hidden_noise";
    record.asset_visibility = "hidden_noise";
    record.display_eligible = false;
  } else {
    // 正常站点默认可见
    record.quality_state = pick(["active", "active", "active", "restricted", "spa_shell"]);
    if (chance(0.35)) record.ai_state = "judged";
  }
  if (chance(0.12)) record.spa_framework = pick(["Vue", "React", "Angular"]);
  if (chance(0.1)) record.cdn_name = pick(["阿里云 CDN", "腾讯云 CDN"]);
  if (chance(0.08)) record.waf_name = pick(["阿里云 WAF", "长亭雷池"]);
  if (source.scope_id) record.scope_id = source.scope_id;
  // 库里 site(task_id, canonical_site) 唯一，同任务同站点只留一条
  const siteKey = source.task_id + "|" + record.site;
  if (siteSeen.has(siteKey)) continue;
  siteSeen.add(siteKey);
  sites.push(record);
}
db.site.insertMany(sites);

const SERVICES = ["http", "https", "ssh", "mysql", "redis", "ftp", "smtp", "mongodb", "postgres", "rdp", "smb", "ldap", "docker", "memcached"];
const PRODUCTS = ["OpenSSH 8.9p1", "nginx 1.24.0", "Apache httpd 2.4.62", "MySQL 8.0.36", "Redis 7.2.4", "Microsoft Windows netbios", "PostgreSQL 15.6", "MongoDB 7.0.14"];
const ORGS = ["某云科技有限公司", "某通信运营有限公司", "某网络服务有限公司", "某数据中心", "某教育网"];
const REGIONS = ["北京", "上海", "广东", "浙江", "江苏", "四川", "湖北", "陕西"];
const ips = [];
const ipSeen = new Set();
for (let i = 0; i < 130; i += 1) {
  const priv = i >= 100;
  const ip = priv ? pick(PRIVATE_IPS) : pick(PUBLIC_IPS);
  const portInfo = [];
  const ports = chance(0.15) ? [] : priv ? [22, 135, 3389, 445, 3306, 6379] : [22, 80, 443, 8080, 8443, 8000, 3306, 6379, 21, 25, 9000, 5601];
  for (const port of ports) if (chance(0.55)) portInfo.push({ port_id: port, service_name: pick(SERVICES), version: chance(0.3) ? pick(PRODUCTS) : "", protocol: "tcp", product: chance(0.3) ? pick(PRODUCTS) : "" });
  const related = domains.filter((d) => d.ips.indexOf(ip) >= 0).map((d) => d.domain);
  const record = {
    _id: oidAt(daysAgo(int(0, 30))),
    seed: true,
    ip: ip,
    domain: related,
    port_info: portInfo,
    os_info: chance(0.4) ? { name: pick(["Linux 5.X", "Windows 10 / 11 / Server 2016-2019", "Linux 2.6.X", "UNIX"]) } : {},
    ip_type: priv ? "PRIVATE" : "PUBLIC",
    task_id: taskFor(),
    geo_asn: priv ? {} : { number: int(4000, 59000), organization: pick(ORGS) },
    geo_city: priv ? {} : { city: pick(REGIONS), region_name: pick(REGIONS), country_name: "中国" },
    save_date: at(),
    update_date: at(),
  };
  if (!priv && chance(0.12)) record.cdn_name = pick(["阿里云 CDN", "腾讯云 CDN"]);
  // 库里 ip(task_id, ip) 唯一
  const ipKey = record.task_id + "|" + ip;
  if (ipSeen.has(ipKey)) continue;
  ipSeen.add(ipKey);
  ips.push(record);
}
db.ip.insertMany(ips);

const certs = [];
const certSeen = new Set();
for (let i = 0; i < 70; i += 1) {
  const base = pick(BASES);
  const ip = pick(PUBLIC_IPS);
  const tid = taskFor();
  // 库里 cert(task_id, ip, port) 唯一
  const certKey = tid + "|" + ip + "|443";
  if (certSeen.has(certKey)) continue;
  certSeen.add(certKey);
  const san = ["DNS:" + base, "DNS:*." + base];
  const expired = chance(0.15);
  certs.push({
    _id: oidAt(daysAgo(int(0, 30))),
    seed: true,
    ip: ip,
    port: 443,
    task_id: tid,
    source: "ssl_cert",
    target: "www." + base,
    save_date: at(),
    cert: {
      subject_dn: "CN=*." + base + ", O=Demo Corp, C=CN",
      issuer_dn: pick(["CN=R3, O=Let's Encrypt, C=US", "CN=R11, O=Let's Encrypt, C=US", "CN=Encryption Everywhere DV TLS CA, O=DigiCert, C=US"]),
      signature_algorithm: "sha256WithRSAEncryption",
      serial_number: String(int(1000000000000000, 9999999999999999)),
      validity: { start: expired ? "2025-12-01 00:00:00" : "2026-11-01 00:00:00", end: expired ? "2026-02-28 23:59:59" : "2027-01-30 23:59:59", expired: expired },
      subject: { common_name: "*." + base, organizational: "Demo Corp" },
      issuer: { common_name: "R3", organizational: "Let's Encrypt" },
      fingerprint: { sha1: oidAt(now).toString().slice(0, 40), sha256: oidAt(now).toString() + oidAt(now).toString().slice(0, 24), md5: oidAt(now).toString().slice(0, 32) },
      extensions: { subjectAltName: san.join(", ") },
    },
  });
}
db.cert.insertMany(certs);

const PATHS = ["/", "/index.html", "/login", "/api/user/list", "/api/v1/pods", "/static/js/app.js", "/assets/index.css", "/about", "/news/list", "/product/detail", "/cart", "/order/submit", "/upload/image", "/download/report.pdf", "/admin/dashboard", "/health", "/actuator/health", "/graphql", "/ws/socket", "/api/search?q=test", "/sitemap.xml", "/robots.txt"];
const urls = [];
const urlSeen = new Set();
for (let i = 0; i < 900; i += 1) {
  const site = pick(sites);
  const full = site.site + pick(PATHS);
  // 库里 url(task_id, url) 唯一
  const urlKey = site.task_id + "|" + full;
  if (urlSeen.has(urlKey)) continue;
  urlSeen.add(urlKey);
  urls.push({
    _id: oidAt(daysAgo(int(0, 30))),
    seed: true,
    url: full,
    site: site.site,
    title: chance(0.4) ? site.title : "",
    status_code: pick([200, 200, 200, 200, 301, 302, 403, 404]),
    content_length: int(180, 420000),
    url_type: pick(["crawler", "crawler", "dir_scan", "seed"]),
    source: pick(["site_spider", "dir_scan", "site_identify"]),
    task_id: site.task_id,
    save_date: at(),
  });
}
db.url.insertMany(urls);

const LEAKS = [
  ["/.git/config", 200, "ffuf"], ["/actuator/env", 200, "framework_probe"], ["/swagger-ui.html", 200, "framework_probe"],
  ["/druid/index.html", 200, "framework_probe"], ["/phpinfo.php", 200, "ffuf"], ["/WEB-INF/web.xml", 200, "ffuf"],
  ["/.env", 200, "ffuf"], ["/backup.zip", 200, "ffuf"], ["/console/login/LoginForm.jsp", 200, "ffuf"], ["/elfinder.html", 200, "wayback"],
  ["/server-status", 200, "ffuf"], ["/wp-login.php", 200, "ffuf"], ["/admin/login", 200, "bing"], ["/api/v1/pods", 403, "ffuf"],
  ["/.svn/entries", 200, "ffuf"], ["/config.json", 200, "wayback"], ["/dump.sql", 200, "bing"], ["/test.php", 200, "ffuf"],
  ["/manager/html", 401, "ffuf"], ["/solr/admin", 200, "wayback"], ["/xxl-job-admin", 200, "bing"], ["/nacos/v1/auth/users", 200, "wayback"],
];
const fileleaks = [];
const leakSeen = new Set();
for (let i = 0; i < 64; i += 1) {
  const site = pick(sites);
  const leak = pick(LEAKS);
  const redirect = chance(0.25);
  const leakUrl = site.site.replace(":80", "") + leak[0];
  // 库里 fileleak(task_id, url) 唯一
  const leakKey = site.task_id + "|" + leakUrl;
  if (leakSeen.has(leakKey)) continue;
  leakSeen.add(leakKey);
  const record = {
    _id: oidAt(daysAgo(int(0, 30))),
    seed: true,
    url: leakUrl,
    site: site.site,
    title: chance(0.5) ? site.title : "",
    status_code: leak[1],
    content_length: int(240, 90000),
    scanner: leak[2],
    source: leak[2],
    sources: [leak[2]],
    task_id: site.task_id,
    save_date: at(),
  };
  if (redirect) {
    record.redirect_url = "https://sso.demo-corp.example/cas/login?service=" + encodeURIComponent(site.site);
    record.redirect_host = "sso.demo-corp.example";
    record.redirect_type = chance(0.5) ? "sso" : "same_origin";
    record.final_url = record.redirect_url;
    record.final_status_code = 200;
    record.final_title = "统一身份认证";
  }
  fileleaks.push(record);
}
db.fileleak.insertMany(fileleaks);

const CLUE_TYPES = ["all_url", "all_url", "all_url", "domain", "domain", "url", "subdomain", "subdomain", "ip", "internal_host"];
const clues = [];
const clueSeen = new Set();
for (let i = 0; i < 190; i += 1) {
  const site = pick(sites);
  const type = pick(CLUE_TYPES);
  const content =
    type === "all_url" ? "https://" + pick(SUBS) + "." + pick(BASES) + pick(PATHS)
    : type === "subdomain" ? pick(SUBS) + "." + pick(BASES)
    : type === "ip" ? pick(PUBLIC_IPS)
    : pick(SUBS) + "." + pick(BASES) + ":" + int(80, 9443);
  // 库里 wih(task_id, fnv_hash) 唯一，fnv_hash 对内容做指纹
  const clueHash = fnv1a(site.task_id + "|" + type + "|" + content);
  const clueKey = site.task_id + "|" + clueHash;
  if (clueSeen.has(clueKey)) continue;
  clueSeen.add(clueKey);
  clues.push({
    _id: oidAt(daysAgo(int(0, 30))),
    seed: true,
    record_type: type,
    fnv_hash: clueHash,
    content: content,
    site: site.site,
    source: pick(["katana_js", "katana_all_url"]),
    sources: ["katana_js"],
    collector: "katana",
    evidence_type: type === "all_url" ? "hae_all_url" : "crawler_discovered_domain",
    url_site: type === "all_url" ? content.split("/").slice(0, 3).join("/") : "",
    discovered_from: site.site + "/static/js/app.js",
    task_id: site.task_id,
    save_date: at(),
  });
}
db.wih.insertMany(clues);

const RULES = [
  ["Nginx", "header=\"nginx/1.24.0\""],
  ["Apache", "header=\"Apache/2.4.62\""],
  ["Tomcat", "header=\"Apache-Coyote\""],
  ["Spring Boot", "body=\"Whitelabel Error Page\""],
  ["Shiro", "header=\"rememberMe=deleteMe\""],
  ["jQuery", "body=\"jquery.min.js\""],
  ["Vue.js", "body=\"vue.runtime.min.js\""],
  ["React", "body=\"react-dom\""],
  ["Element-ui", "body=\"element-ui\""],
  ["ECharts", "body=\"echarts.min.js\""],
  ["Bootstrap", "body=\"bootstrap.min.css\""],
  ["Ant Design", "body=\"anticon\""],
  ["Druid", "body=\"DruidStatView\""],
  ["Swagger", "body=\"swagger-ui.css\""],
  ["WordPress", "body=\"wp-content/themes\""],
  ["PHP", "header=\"PHPSESSID\""],
  ["GitLab", "body=\"gitlab\""],
  ["Jenkins", "header=\"X-Jenkins\""],
  ["Grafana", "title=\"Grafana\""],
  ["Kibana", "title=\"Kibana\""],
  ["Zabbix", "title=\"Zabbix\""],
];
const fingerprints = RULES.map(([name, humanRule]) => {
  const date = daysAgo(int(5, 60));
  return {
    _id: oidAt(date),
    seed: true,
    name: name,
    human_rule: humanRule,
    update_date: clock(date),
  };
});
db.fingerprint.insertMany(fingerprints);

/* -------------------------------------------------- 计划任务 */
const SCHEDULE_PLANS = [
  ["门户网站季度巡检", "demo-corp.example", "recurrent_scan", "0 3 * * 1", "scheduled", 14, "2026-12-08 03:00:00"],
  ["办公网资产周报", "10.20.0.0/16", "recurrent_scan", "30 2 * * *", "scheduled", 41, "2026-12-13 02:30:00"],
  ["电商系统专项复核", "demo-shop.example", "recurrent_scan", "0 4 15 * *", "stop", 6, "2026-11-15 04:00:00"],
  ["新分支机构开网扫描", "172.16.8.0/24", "future_scan", "", "scheduled", 0, "-"],
  ["历史站点回归排查", "stage.demo-corp.example", "future_scan", "", "done", 1, "2026-12-01 09:30:00"],
];
const schedules = SCHEDULE_PLANS.map(([name, target, type, cron, status, runs, lastRun], index) => {
  const policy = policies[index % policies.length];
  const record = {
    _id: oidAt(daysAgo(30 - index)),
    seed: true,
    name: name,
    target: target,
    task_tag: "task",
    schedule_type: type,
    policy_id: policy._id.toString(),
    policy_name: policy.name,
    cron: cron,
    start_date: type === "future_scan" ? "2026-12-20 10:00:00" : "",
    next_run_date: type === "recurrent_scan" ? "2026-12-14 03:00:00" : "2026-12-20 10:00:00",
    status: status,
    run_number: runs,
    last_run_time: runs ? 1 : 0,
    last_run_date: lastRun,
  };
  if (status === "done") record.next_run_date = "-";
  return record;
});
db.task_schedule.insertMany(schedules);

/* -------------------------------------------------- 指纹命中统计 */
// 按 site.finger 里出现过的名字累计，量级与站点数相当
const fingerCounts = new Map();
for (const record of sites) {
  if (record.quality_state === "hidden_noise") continue;
  for (const finger of record.finger || []) {
    fingerCounts.set(finger.name, (fingerCounts.get(finger.name) || 0) + 1);
  }
}
const statFingers = [...fingerCounts.entries()].map(([name, cnt], index) => ({
  _id: oidAt(daysAgo(20, index)),
  seed: true,
  name: name,
  cnt: cnt,
}));
db.stat_finger.insertMany(statFingers);

printjson({
  task: tasks.length,
  task_stage: stages.length,
  domain: domains.length,
  site: sites.length,
  ip: ips.length,
  cert: certs.length,
  url: urls.length,
  fileleak: fileleaks.length,
  wih: clues.length,
  fingerprint: fingerprints.length,
  asset_scope: scopes.length,
  policy: policies.length,
});
