# 漏洞情報來源與更新機制（v2.1.0 增量並行）

原則：**只下載情報入機構本機比對，資產清單唔上傳**；中央機定時更新分發內網，離線匯入包後備；每條漏洞標來源/日期/CVSS/KEV/EPSS/信心分；唔抄襲專有漏洞庫、唔繞過付費授權、唔利用漏洞驗證。逐個來源核實官方連結/授權/更新方式先接入，未核實標示未接入唔扮（核實日期：2026-12-19）。

| 來源 | 狀態 | 官方連結/更新 | 授權要點 |
|---|---|---|---|
| CISA KEV | 已核實，中央機/瀏覽器下載 | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json ，工作日 JSON | CC0 1.0；唔可用 CISA logo 暗示認可 |
| FIRST EPSS | 已核實，中央機每日 CSV | https://epss.empiricalsecurity.com/epss_scores-current.csv.gz ；API https://api.first.org/data/v1/epss 只作小批量 | 免費公開、免登記（FIRST EPSS SIG / Empirical Security）；30 日被利用概率排序 |
| HKCERT 保安快訊 | 已核實，中央機 RSS | https://www.hkcert.org/getrss/security-bulletin | HKCERT 自創內容 CC 3.0 香港版；第三方內容除外，保留出處連結 |
| NVD API 2.0（CPE） | 已核實，解析+離線匯入 | https://services.nvd.nist.gov/rest/json/cves/2.0 ，lastMod 增量（≤120 日窗） | NVD Terms of Use；無 Key 5 次/30 秒、有 Key 50 次/30 秒，程式夾到上限唔可調快過官方 |
| OSV.dev | 已核實，解析+離線匯入 | https://api.osv.dev/v1/query ，生態系批量檔 | 逐來源授權（GHSA/PyPI/Go CC BY 4.0、RustSec CC0、Ubuntu CC BY-SA 4.0 等），保留出處，唔宣稱單一授權 |
| GitHub Advisory Database | 已核實，解析+離線匯入 | https://github.com/advisories ，GraphQL/REST | CC BY 4.0，標示出處 |
| Microsoft MSRC CVRF | 已核實，解析+離線匯入 | https://api.msrc.microsoft.com/cvrf/v3.0/updates ，每月 Patch Tuesday | 公開 API 免 Key；跟 Security Update Guide 條款；CORS 不支援，要經中央機下載 |
| Ubuntu USN/OSV | 已核實，解析+離線匯入 | https://github.com/canonical/ubuntu-security-notices ，OSV/USN JSON + OVAL | CC BY-SA 4.0（標示+相同授權） |
| Red Hat CSAF/VEX | 已核實，解析+離線匯入 | https://access.redhat.com/security/data ，CSAF/VEX 公開檔 | CC BY 4.0（Red Hat Security Data） |
| Debian | **未逐項核實直接授權，標示未直接接入** | 經 OSV Debian 生態系取得 | 只作 parser-only，唔宣稱直接 feed 已接入 |

## 點運作
- **中央機**：按「排程與速率設定中心」定時下載 KEV + EPSS（每日 CSV，只保留同 KEV 有關分數）+ HKCERT RSS，分發內網 `/api/intel`；職員機唔使各自出外網。逐來源失敗保留舊資料，記錄上次成功時間。
- **本機比對**：軟件清單精確版本比對（套件名正規化 + affected ranges / CPE），減誤報；漏洞按 KEV → EPSS → CVSS 排序。
- **匯入**：「營運跟進」可匯入 OSV/GHSA/MSRC/CSAF JSON、EPSS CSV、HKCERT RSS、Nessus/Greenbone CSV/XML、Wazuh JSON（只讀解析機構自己嘅掃描報告），合併去重保留來源/CVSS/KEV/EPSS。已有專業工具嘅機構可借力，唔使重掃。
- **離線情報包**：匯出/匯入 JSON（剔除密鑰），俾唔上網內網用 USB/共享碟傳。
- **漏洞庫健康頁**：逐來源條數/新鮮度/覆蓋產品類別/上次成功更新/授權/已核實或未接入標示。
- **排程與速率**：情報/保安資訊/備份提醒/掃描/每週摘要可調頻率、時間、星期、避繁忙範本、隨機抖動；下載限速、同時連線、掃描強度（溫和預設）、重試；來源最短間隔夾到官方上限（例如 NVD 無 Key 最短 6 秒），調幾快都唔會超過。瀏覽器關閉唔保證背景執行，中央機排程較可靠，介面有講明。
- 唔填假 CVE/假分數；示範資料清楚標示；來源同日期寫入報告。

## 简体中文要点
只下载情报入机构本机对比，资产不上传；中央机定时更新分发内网，离线导入包后备。KEV（CC0）、EPSS（免费）、HKCERT RSS 已核实并由中央机下载；NVD/OSV/GHSA/MSRC/Ubuntu/Red Hat 已核实授权，作解析+离线导入；Debian 直接授权未逐项核实，标示未直接接入。不抄专有漏洞库、不绕付费授权、不用漏洞验证。速率设置夹到官方上限。

## English summary
Intel is downloaded into the institution and matched locally; asset lists never leave. The central intranet server fetches KEV (CC0), FIRST EPSS daily CSV and HKCERT RSS on schedule and distributes them on the LAN, keeping old data per source on failure. NVD/OSV/GHSA/MSRC/Ubuntu/Red Hat licences were verified for parser + offline import; Debian direct licensing was not individually verified and is labelled not directly connected. Scanner reports (Nessus/Greenbone/Wazuh) can be imported read-only and deduped. Rate settings are clamped to official source limits.

## 廠商公告渠道（v1.6.0）
17 個廠商/來源官方 RSS/API/CSAF/訂閱渠道逐個核實（2026-12-19）並標授權同接入狀態：有官方 feed 嘅做解析器+中央機/手動匯入；只有電郵/公告頁嘅俾訂閱教學+手動匯入；未核實（VMware/Broadcom、TP-Link、Debian）標示未直接接入，唔扮自動。只下載公告本機比對型號版本，資產唔上傳。清單見程式「廠商公告中心」同 docs/MULTI_NETWORK_VENDOR.md。

## v2.1.0 更新更快更全面
- **增量**：KEV/EPSS/HKCERT/GitHub Advisory/MSRC/廠商 feed 用 ETag/Last-Modified 條件請求，冇變回 304 唔重下載；NVD 用 lastMod 日期窗（上次成功減一日重疊、窗 ≤120 日）每頁 200 條，游標存低斷點續傳，每輪最多 5 頁。瀏覽器唔可以手動 set If-None-Match，用 cache revalidation，中央機先係完整條件請求。
- **並行**：不同主機來源並行下載（並行數跟排程設定，上限 4）；EPSS 等 KEV 完成先過濾相關 CVE 分數；廠商公告逐個守間隔（最少 900 秒設定可調慢）。逐來源官方速率上限夾死，調唔快過官方。
- **唔上傳資產**：OSV 逐套件查詢要傳套件名上網，所以刻意唔用，OSV 維持批量檔/解析+離線匯入；所有來源只係下載情報入本機比對。
- **本機索引**：CPE 產品/套件/廠商產品詞索引+快取加速比對，結果同全庫掃描一致。
- **新鮮度儀表板**：逐來源條數/覆蓋產品/上次成功/狀態/錯誤/下次重試，過期警告；更新紀錄入紀錄中心。
- **重試**：失敗指數退避+抖動（上限 1 小時）、尊重 Retry-After、舊資料保留。
- **離線包 v3**：中央機一鍵整包（`/api/intel/offline-pack`）俾無外網分點，含驗證器/游標，唔含資產/密鑰。

简体：增量条件请求（304 不重下载）、NVD 日期窗分页断点续传、多来源并行守官方速率上限、本机索引、新鲜度仪表板、退避重试、离线包 v3；资产永不上传，OSV 逐套件查询因会上传套件名刻意不用。

English: conditional requests (304 = no re-download), NVD lastMod window paging with resumable cursor, parallel multi-source fetch within official rate limits, local CPE/package index, freshness dashboard, backoff retry, offline pack v3. Assets are never uploaded; OSV per-package query is deliberately unused because it would send package names out.
