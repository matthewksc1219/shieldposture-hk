# 產品比較 Product Comparison（2026-12-19 核實，價格以官方頁為準，查唔到寫未核實）

定位：守網安檢係**機構內部用、簡單易用嘅 Vulnerability Check（漏洞檢查/評估）**，唔係滲透測試，唔扮有商業掃描器嘅漏洞庫深度。

## Vulnerability Assessment 角度（重點對手）
| 產品 | 檢查深度 | 認證 vs 非認證掃描 | 報告 | 價格（核實） | 授權/部署 |
|---|---|---|---|---|---|
| Tenable Nessus | 插件庫深、合規範本、Web App（Expert） | 兩者皆可，認證掃描更準 | 專業報告 | Pro US$4,790/年、Expert US$6,790/年；Essentials 免費限非商業 5 IPs | 專有訂閱，本機掃描器 |
| Greenbone/OpenVAS | 網絡/系統已知漏洞、合規審核；Enterprise Feed 更深 | 兩者皆可 | 報告+合規 | Community 免費；BASIC €2,524/年（<150 assets） | 核心 GPL，自架 |
| Qualys VMDR | 資產發現、持續評估、CIS、TruRisk 優先 | Agent+感測器，認證為主 | SaaS dashboard | 按資產計價，公開金額未核實 | SaaS，數據上雲 |
| Rapid7 InsightVM | 動態發現、Real Risk 評分、修復 SLA | Agent/掃描引擎 | Live dashboard | 按資產訂閱，公開金額未核實 | 雲平台 |
| Wazuh 漏洞模組 | Agent 收集軟件清單比對 CVE、設定評估 CIS、SIEM/XDR | Agent 認證式收集 | Dashboard+合規 | 平台免費開源；Cloud 付費價未核實 | GPLv2/AGPLv3 按組件，自架 |
| **守網安檢（我哋）** | 八類檢查（OS/軟件/設定/網絡/網站/雲端/備份/WiFi），深度不及商業漏洞庫，誠實標示 | 非認證優先；認證檢查經本機收集器可選，密碼唔流出 | 簡單/專業/修補跟進三種，PDF/HTML/MD/JSON/CSV，遮蔽匯出 | 內部工具，唔賣廣告 | 本機/內網部署，資料唔上傳 |

## 其他類別代表（逐項摘要）
| 產品 | 類別 | 功能 | 易用/雙模式 | 不同人士 | 價格 | 平台/私隱 | 授權 |
|---|---|---|---|---|---|---|---|
| Zabbix | 監測 | Agent/SNMP 自動發現、告警、Proxy | Web UI，雙模式未核實 | 未核實 | 免費；支援 Silver US$325/月；Cloud US$50/月起 | 自架數據本地 | AGPLv3 |
| PRTG | 監測 | Sensor 監測、自動發現 | 圖形介面 | 未核實 | 100 sensors 免費；500 US$200/月起 | Windows Core/Hosted | 專有 |
| LibreNMS | 監測 | SNMP 發現、圖表、告警 | 需 Linux 架設 | 未核實 | 免費無上限 | 自架本地 | GPLv3 |
| Netdata | 監測 | 每秒指標、ML 異常、零設定圖 | 入門易 | 未核實 | Agent 免費；Cloud 免費 5 nodes；Business US$7/node/月起 | 本地+Cloud 控制面 | Agent GPLv3+，UI NCUL1 |
| Grafana+Prometheus | 監測 | 時序指標+視覺化告警 | 需 PromQL，專業 | 未核實 | 自架免費；Cloud Pro US$19/月起 | 自架/Cloud | Apache-2.0/AGPLv3 |
| Datadog | SaaS 可觀測 | 基建/APM/網絡監測 | 開箱但計費複雜 | 未核實 | Infra Pro US$15/host/月起 | 遙測上雲 | 專有 SaaS |
| SolarWinds NPM | 監測 | 網絡效能/路徑分析 | 精靈式發現 | 未核實 | Starts at US$2,829（週期未核實） | 自架 | 專有 |
| Microsoft Defender | 端點+漏洞管理 | EDR、暴露/漏洞評估、修復追蹤 | M365 入口 | 未核實 | Suite US$12/用戶/月（需 M365 前置） | 雲 SaaS | 專有 |
| Prowler | 雲 CSPM | 2,500+ 檢查、16 供應商、唯讀 | CLI+Local Server | 未核實 | 開源免費；Cloud US$79/帳戶/月起 | 自架本地/Cloud | Apache-2.0 |
| Trivy | 容器掃描 | 映像/fs/repo CVE、IaC、機密、SBOM | CLI/CI | 未核實 | 免費開源 | 本機掃描 | Apache-2.0 |
| Scout Suite | 雲審計 | 多雲設定審計 HTML 報告 | CLI | 未核實 | 免費開源（維護活躍度存疑） | 本機唯讀 | GPL-2.0 |
| NinjaOne | MSP/RMM | 監測、自動修補、遠端、備份 | 雲 dashboard | 未核實 | 按裝置報價，金額未核實 | SaaS 上雲 | 專有 |
| Atera | MSP/RMM | RMM、修補、AI Copilot | 雲平台 | 未核實 | IT 版 US$149/技術員/月起，裝置無限 | SaaS 上雲 | 專有 |
| ManageEngine | 修補+監測 | Endpoint Central/OpManager | Web console | 教育/非牟利折扣（金額未核實） | 免費 25 裝置；Patch <US$1/endpoint/月起 | 自架/雲 | 專有 |

## 我哋強項 / 缺口 / 定位
- **強項**：一般+進階雙模式、紅黃綠燈簡單語言、術語解釋、廣東話朗讀、三語、機構內部部署零上傳、憑證唔流出、網絡/架構圖自動生成可手改、三種報告、員工私隱界線、唔賣廣告。核實所見 19 個對手全部未有證據提供雙模式/長者 SEN/繁中優先——真空位。
- **缺口（排入優化批次）**：漏洞庫深度（靠官方來源匯入，唔及 Nessus/Greenbone 插件庫）、即時監測告警（唔及 Zabbix/Netdata）、認證掃描自動化、雲端 API 直連（現為清單+匯入）、多用戶協作/中央伺服器。
- **定位**：家庭/小商戶/教會學校/中小企機構內部漏洞檢查第一步；專業 IT 可配合 Wazuh/Prowler/Trivy 等免費開源深化。


## v1.5.0 比較後補缺口（2026-12-19，對照上表已核實功能，唔新增未核實價格/功能宣稱）
| 缺口（對手已有） | 來源對照 | v1.5.0 補法 | 仍有差距（誠實） |
|---|---|---|---|
| 誤報管理/證據信心/覆檢對比 | Nessus/Greenbone 認證掃描更準、報告專業 | 證據信心分、重掃自動對比（新增/已修/持續）、例外到期提醒、掃描覆蓋率指標 | 插件庫深度仍不及，信心分係本機證據規則唔係廠商驗證 |
| 修復 SLA/逾期升級 | Rapid7 修復 SLA、Defender 修復追蹤 | 嚴重7日/高30日範本（可改）、逾期升級管理層清單、修補率趨勢 | 唔自動修補，要人批准執行 |
| 資產發現/影子 IT | Qualys 資產發現、Zabbix/PRTG 自動發現 | 匯入/收集器比對新設備提醒、影子 IT 申報清單（未登記雲服務/軟件） | 瀏覽器唔主動掃內網，靠收集器/匯入/申報 |
| 對外暴露（證書/DNS/公開埠） | Qualys/Rapid7 持續評估、Prowler 雲檢查 | SSL 到期、SPF/DKIM/DMARC 指引、公開埠申報比對（只查自有域名、唯讀申報） | 唔主動探測第三方，DNS 記錄靠申報/匯入核對 |
| SBOM/軟件清單比對 | Trivy SBOM、Wazuh 軟件清單比對 CVE | SBOM-lite：軟件版本清單 CSV 匯入比對已知漏洞、未授權/過期提示 | 唔及 Trivy 映像掃描同 Wazuh Agent 深度 |
| 通知/週報 | Zabbix/PRTG 告警、NinjaOne 雲 dashboard | 內網電郵/列印待辦摘要範本（唔自動外發、用戶確認先送）、每週管理層摘要自動生成 | 唔做即時告警推送（唔係 SOC） |
| 大機構效能/易用 | 商業 dashboard 篩選分頁 | 資產搜尋篩選分頁、批量指派、快捷鍵清單、列印版面優化 | 超大資產量仍建議配合專業工具 |

| VLAN/虛擬化盤點 | 商業掃描器/監測工具多數靠感測器/Agent 深入網絡與 hypervisor | VLAN 標記/篩選/覆蓋率、宿主機/VM/容器/VDI 唯讀匯入、快照/備份/蔓延/管理暴露檢查 | 瀏覽器跨唔到 VLAN、唔登入 hypervisor；靠每 VLAN 收集器/授權 trunk/唯讀匯出，未覆蓋誠實列出 |
| 多來源漏洞庫 | Nessus/Greenbone 專有/訂閱 feed 更深 | 官方公開來源（KEV/EPSS/HKCERT 中央下載，NVD/OSV/GHSA/MSRC/Ubuntu/Red Hat 解析匯入）+ 掃描器報告匯入去重 | 公開來源深度不及專有 feed；Debian 直接授權未核實標示未接入 |
| 排程/速率控制 | 商業工具可排程限速 | 五項排程可調、避繁忙抖動、三檔預設、速率夾到官方上限 | 瀏覽器關閉唔保證背景執行，中央機較可靠 |

## 若要買現成，邊類適合邊種場景
家庭：Netdata/PRTG Freeware。 小商戶：PRTG/ManageEngine 免費起步+Defender（如用 M365）。 教會/學校：LibreNMS/Zabbix 自架免費。 中小企：Wazuh 自架+OpenVAS BASIC/Nessus，修補 Atera/NinjaOne。 專業 IT：Grafana+Prometheus、Trivy、Prowler、Datadog（預算充足）。

## 機構場景定位（學校/院舍/NGO/教會/中小企）
呢啲機構共通痛點：IT 人手少或兼任、預算有限、職員年齡層廣、多地點/多中心、要向管理層/董事會/資助方交代。守網安檢定位係機構內部第一步：免費本機功能完整唔強迫買嘢、大字簡單語言紅黃綠燈、地點→樓層→房間分圖、每房健康分、簡單版報告機構摘要（風險/已修/未修/需要資源，唔誇大合規、唔扮通過認證/審計）、學生/院友/受助者私隱界線、全機構唔賣廣告。商業掃描器（Nessus/Qualys/Rapid7）漏洞庫更深但按年收費同需專人操作；免費開源（Wazuh/Zabbix/Greenbone Community）功能強但架設維護門檻高。學校可配合 ManageEngine 教育折扣/Defender（如用 M365）；院舍/NGO 先用本工具盤點修補，再按需要搵外判 IT 深化。

## v1.6.0 補缺口（多網絡＋廠商公告）
對照商業工具多站點/多網段檢視同廠商公告訂閱（借鑑模式唔抄襲）：逐網絡登記評分彙總、SSID↔VLAN 對照、訪客隔離警告、逐網絡排程；廠商公告中心按資產建議訂閱、官方渠道核實標示、本機比對唔上傳資產。仍有差距（誠實）：瀏覽器跨唔到網段要逐網絡收集器；部分廠商無官方 feed 只能訂閱+手動匯入；公告比對靠型號/版本申報準確度。

## v1.7.0 補缺口（公開版新手與分享）
對照商業工具 onboarding/報告分享/工單/資產標籤（借鑑模式唔抄襲）：一鍵示範唔使登記、收集器 QR 引導、遮蔽分享包自動查漏、工單 CSV、QR 標籤、離線情報包、無障礙清單、千台分頁。仍有差距（誠實）：QR 標籤要機構自己內網地址先掃到狀態；分享包係摘要唔係審計；效能證據係本機測試唔係真千台環境。

## v1.8.0 補缺口（多分點/AI/防守管理/日曆）
對照商業工具多站點總覽、AI 助手、政策/成熟度、日曆整合（借鑑模式唔抄襲）：彙總檔匯入唔上傳、AI 本機答題標證據、防守日曆 ICS 通用標題。仍有差距（誠實）：分點要人手傳彙總檔冇即時同步（中央版先有）；AI 係本機規則+可選自帶 Agent，唔係大型模型；成熟度係自我評估唔係認證。

## 简体中文要点 / English key points
本文件繁体中文为正本；核心原则：只读检测、修补先批准、资料只存本机/内网、永不卖广告、诚实标示未验事项。This document is authoritative in Traditional Chinese; core principles: read-only checks, approval before patching, data stays local/intranet, never any ads, unverified items labelled honestly. 界面本身繁/简/英三语齐全即时切换。The app UI itself is fully trilingual (Traditional/Simplified/English) with instant switching.

## v1.9.0 品質收尾（唔加新功能）
全程式回歸測試、三尺寸版面再審、文件三語補齊、公開版 README 介紹優化、已知限制頁誠實列明（docs/KNOWN_LIMITATIONS.md）。之後停加功能，等真實機構回饋先決定下一步；唔接觸機構派試點、唔收款（Kenny 決定）。
