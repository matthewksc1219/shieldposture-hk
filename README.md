# 守網安檢 ShieldPosture HK v2.1.0

> **俾邊個用**：學校、院舍、NGO、教會、中小企嘅 IT 負責人同管理層——冇專職保安團隊都用到。**點開始**：開網頁版一鍵示範（唔使登記），再用收集器加入自己設備。**界線**：唯讀檢測、修補先批准、資料只存本機/內網、永不賣廣告、唔係 SOC。已知限制見 docs/KNOWN_LIMITATIONS.md。
> **谁适用**：学校、院舍、NGO、教会、中小企的 IT 负责人和管理层；一键示范不用登记；只读检测、资料只存本机/内网、永不卖广告、不是 SOC。
> **Who it is for**: IT leads and management in schools, care homes, NGOs, churches and SMEs. One-click demo with no registration; read-only checks, data stays local/intranet, never any ads, not a SOC.


機構內部用、簡單易用嘅**機構綜合安全中心（定期檢查+即時保安資訊+待辦跟進；唔係 SOC/24小時監控/即時入侵偵測） Vulnerability Check**（唔係滲透測試）：**一次過掃描所有漏洞**（已加入/已匯入資產）、健康分、漏洞清單（CVE/CVSS/KEV 格式）、修補計劃、雲端檢查清單、AI 分析（本機規則免費；可選最多 5 個自帶 Agent，本地/免費優先）。本機優先、唯讀檢測、修補先預覽批准。

> 誠實界線：瀏覽器 WebApp 掃唔到你內網所有設備。「一次過」係編排所有已連接、已匯入、收集器回報嘅資產一次過檢查；未加入嘅設備列入「未覆蓋」清單並教你點加入。只可檢測你擁有或已獲書面授權嘅網絡/設備/雲端帳戶。唔提供未授權掃描、入侵、漏洞利用、密碼爆破或繞過登入/加密。

## 點用（3 步）
1. 開 `index.html`（或經 GitHub Pages），完成授權確認。
2. 撳首屏大掣「一次過掃描所有漏洞」；未有資料可先載入示範、匯入收集器結果或手動加入設備。
3. 睇總結最重要事項 → 一鍵生成修補計劃 → 備份、預覽、批准後自行執行修補 → 覆檢。

## 收集器（唯讀，先睇內容先運行）
- Windows：`powershell -ExecutionPolicy Bypass -File collectors\Collect-Windows.ps1`
- Linux：`python3 collectors/collect_linux.py`
- macOS：`sh collectors/collect_macos.sh`
- 漏洞庫更新更快更全面（v2.1.0）：增量更新只下載有變（ETag/Last-Modified/NVD 日期窗）、多來源並行下載（KEV/NVD/GitHub Advisory/EPSS/MSRC/HKCERT/廠商公告，逐來源守官方速率上限）、本機 CPE/套件索引加速比對、新鮮度儀表板（逐來源條數/覆蓋產品/幾時更新/過期警告）、失敗自動退避重試、NVD 分頁斷點續傳、離線情報包 v3。資產清單永不上傳。
- 快速掃描（v2.0.0，重點版）：收集器加 `--quick --subnets 192.168.1.0/24`（Windows `-Quick -Subnets ...`），只探測你授權嘅私人網段（公開/過大網段拒絕唔探），ARP/鄰居表+常見埠溫和並行探測（速率上限預設 10/秒），結果即時串流顯示、新設備即時提醒、離線設備最後出現時間、設備指紋準確度、一鍵快速掃描一頁紙。快速掃描只查重點，全面檢查先查晒 17 項。

產生 JSON 後喺 WebApp「報告與匯入」匯入。腳本唔改系統、唔上傳；取唔到嘅項目如實標 `null`（唔知）。

## 特點
- 一般模式（大字大掣三步）＋進階模式（資產表、漏洞篩選、CVSS/KEV、掃描範圍/深度、修補批次、雲端檢查、AI Agent 設定、指令預覽）
- 繁體中文（預設，香港用字）/簡體中文/English 即時切換並記住選擇
- 無障礙：字體三檔、高對比、減少動畫、朗讀總覽、鍵盤與螢幕閱讀器標籤
- 私隱：資料只存裝置 localStorage；AI Key 只存工作階段、匯出剔除；AI 分析送出前預覽匿名彙總（只有數量，冇主機名/IP）逐次同意
- 廣告：**永不賣廣告**——免費版/付費版/任何機構類型（公司/學校/院舍/NGO/教會）都冇廣告、冇廣告示範位、冇去廣告開關、冇廣告追蹤程式碼。設計原則：機構內部保安工具，唔用機構資料賺廣告錢
- 機構內部：內網/本機部署、角色分工（老闆/IT 管理員/員工）、部門指派跟進、員工私隱界線、憑證唔流出（見 docs/INTERNAL_DEPLOYMENT.md）
- 報告：簡單/專業/修補跟進三種，PDF 列印/HTML/Markdown/JSON/CSV，可遮蔽 IP/主機名
- 圖表：網絡圖+系統架構圖自動生成（推測連接虛線標示），可拖放手改、Undo、重新掃描合併、匯出 PNG/SVG/PDF
- 機構類型範本（v1.1.0）：公司/學校/院舍/NGO/教會，自動帶入房間、角色名稱、報告講法；學生/院友/受助者私隱界線，全機構唔賣廣告
- 分房間（v1.1.0）：地點→樓層→房間→設備，全部/單房間/單樓層睇圖、房間框分區、批量歸房、每房健康分、雲端虛擬房間、房間 CSV 匯入匯出、報告每房間一覽
- PWA：首次開啟需要網絡（網站版），之後可離線使用；亦可直接開本機 `index.html`
- 營運跟進（v1.5.0）：比較商業工具後補缺口——掃描覆蓋率/證據信心分/重掃對比/例外到期、修補 SLA（嚴重7日/高30日範本可改、逾期升級、修補率趨勢）、資產發現新設備提醒+影子 IT、SSL/DNS(SPF/DKIM/DMARC)/公開埠申報比對、SBOM-lite 軟件清單精確版本比對、每週管理層摘要範本（唔自動外發）、資產搜尋分頁批量指派、快捷鍵清單、列印優化
- 多來源漏洞庫（v1.5.0）：KEV/EPSS/HKCERT 中央機定時下載分發內網，NVD(CPE)/OSV/GHSA/MSRC/Ubuntu/Red Hat 解析+離線匯入（逐來源核實授權，Debian 未核實標示未直接接入），Nessus/Greenbone/Wazuh 報告匯入合併去重，漏洞庫健康頁，KEV→EPSS→CVSS 排序；只下載情報本機比對、資產唔上傳
- 排程與速率設定中心（v1.5.0）：情報/保安資訊/備份提醒/掃描/每週摘要可調頻率時間星期避繁忙抖動；一般模式慳流量/平衡/即時三檔，進階逐項微調下載限速/連線/掃描強度/重試；夾到官方 rate limit 唔可調快過；下次執行預覽+上次結果，設定匯出匯入剔除密鑰
- VLAN + 虛擬化重點場景（v1.5.0）：資產標 VLAN/網段、網絡圖按 VLAN 篩選、每 VLAN 健康分覆蓋率、未覆蓋誠實列出點加入（瀏覽器跨唔到 VLAN）；宿主機 Hyper-V/ESXi/Proxmox/XCP-ng 版本過支援期/管理介面暴露、VM 蔓延/快照年齡（快照唔係備份）/定時備份/單一宿主機風險、vSwitch/port group 對應 VLAN、容器映像/VDI；唯讀匯入範本，憑證內部不流出，唔自動改 VM 設定，詳見 docs/VLAN_VIRTUALIZATION.md
- 三語（v1.5.0）：繁體（預設香港用字）/簡體/English 1,298 字串對齊，介面/提示/錯誤/報告/教學即時切換記住選擇，報告語言可獨立揀，自動測試驗證零缺漏
- 跨裝置（v1.4.0）：「跨裝置」頁三種配合——A 機構內網中央伺服器（推薦，電腦做主機、iPad/手機掃 QR 一次性配對碼登入同一份資料即時同步、裝置可撤銷、離線排隊補同步、衝突俾用戶揀唔靜默覆蓋）；B 單機 PWA 各裝置獨立；C 主密碼加密接力檔（AirDrop/USB/共享碟，匯入預覽差異揀合併/對方/自己，密碼 Key 自動剔除）。同步狀態一目了然，教學中心加「電腦+iPad 點配合」任務卡，詳見 docs/CROSS_DEVICE.md

- 多網絡＋廠商公告中心（v1.6.0）：多個有線網段/多條 WAN/多個 WiFi SSID 逐個登記（地點/VLAN/用途/負責人）、逐網絡評分彙總、網絡圖按網絡/SSID 篩選、SSID↔VLAN 對照、訪客網掂到內網警告、mesh 同名歸組唔收集 WiFi 密碼、逐網絡定時檢測、未覆蓋誠實列出點加入；廠商公告中心 17 個官方渠道逐個核實（Microsoft/Apple/Google/Adobe/VMware/Fortinet/Cisco/Synology/QNAP 等，未核實標示未接入）、按資產建議訂閱、只下載公告本機比對型號版本資產唔上傳、重要又有關先 pop-up，詳見 docs/MULTI_NETWORK_VENDOR.md

- 公開版新手與分享（v1.7.0）：一鍵示範唔使登記、收集器 Win/Linux/macOS 圖文+QR 下載、董事會/資助方遮蔽分享包自動查漏、修補工單 CSV/列印俾外判 IT、資產 QR 標籤貼設備掃碼睇狀態（只開本機/內網、唔上傳）、離線情報包俾無外網分點、無障礙再審核、千台設備分頁效能測試，詳見 docs/PUBLIC_ONBOARDING_SHARING.md

- 多分點＋AI 防守加強＋防守管理＋防守日曆（v1.8.0）：總部一頁睇各分點評分（彙總檔匯入唔上傳）、預算估算表、桌面演練、合約保養總表、三語海報、回饋範本、版本更新溫和提示；AI 問答標根據數據、弱點連鎖防守推演、廠商公告三語摘要、釣魚逐項解釋、修補排期、異常本機統計、管理層一頁、弱項測驗；政策範本庫、責任矩陣連代理人、成熟度路線圖、事件指揮、15 分鐘防守會議；ICS 日曆匯入 Google/Outlook/Apple 通用標題唔洩內網，詳見 docs/MULTI_SITE_GOVERNANCE_CALENDAR.md

- 紀錄中心（v2.0.0）：掃描/修補/登入審計/系統事件/通知/報告/匯入/設定/事件統一清單，時間邊個做乜結果一目了然；可搜尋篩選匯出 CSV/JSON、保留期設定、敏感資料遮蔽；密碼同 Key 永不入紀錄（自動清洗）。一般模式白話、進階模式詳細；中央伺服器審計可匯入合併。

## 文件
- `docs/USER_MANUAL.md` 用戶手冊（三語核心）
- `docs/SECURITY_BOUNDARIES.md` 保安與合法界線
- `docs/COLLECTORS.md` 收集器說明
- `docs/PRODUCT_COMPARISON.md` 市面產品逐項比較（2026-12-19 核實）
- `docs/GITHUB_REFERENCES.md` GitHub 參考項目與授權
- `docs/VULN_SOURCES.md` 漏洞情報來源與更新機制
- `docs/PLATFORM_AND_PUBLISHING.md` 平台/發布/變現建議
- `docs/NAME_AND_ICON.md` 名稱定案紀錄與圖示設計
- `docs/WEBAPP_AND_SERVER.md` WebApp 三種用法 + 中央內網伺服器（多用戶/QR/審計）
- `docs/CROSS_DEVICE.md` 跨裝置配合（電腦+iPad/手機：中央同步/單機 PWA/加密接力，三語要點）
- `docs/MULTI_NETWORK_VENDOR.md` 多網絡＋廠商公告中心（三語要點）
- `docs/VLAN_VIRTUALIZATION.md` VLAN 與虛擬化重點場景（界線/匯入範本/教學/報告，三語要點）

## 測試
```bash
node tests/run-tests.js        # 核心邏輯/三語/私隱/全掃編排
python3 tests/browser_test.py  # 瀏覽器自測 + 三尺寸截圖（截圖只留本機）
python3 scripts/automate.py    # 一鍵流水線：測試→密鑰掃描→打包 SHA-256→manifest
```

## 未驗事項（誠實標示）
真實 Windows/macOS 真機收集器、真雲端帳戶唯讀連線、真 AI Key 連線、真網絡掃描準確度、真 iPad Safari PWA/配對掃碼、真 hypervisor/VLAN 環境匯入、真 KEV/EPSS/HKCERT 機構網絡下載、商標/域名/社交正式查核、PWA 真機安裝與朗讀質素。Linux 收集器已喺 Ubuntu 24.04 實測運行；解析器以 mock 測試為主。

---

## 简体中文简介
守网安检 ShieldPosture HK：一次过扫描所有漏洞（已加入/已导入资产）、健康分、漏洞清单、修补计划、云端检查、AI 分析（本机规则免费，可选最多 5 个自带 Agent，本地/免费优先）。v1.5.0 加营运跟进（覆盖率/SLA/影子 IT/暴露/SBOM-lite/每周摘要）、多来源漏洞库（KEV/EPSS/HKCERT 中央下载，NVD/OSV/GHSA/MSRC/Ubuntu/Red Hat 解析导入，Debian 未核实标示）、排程与速率中心（夹到官方上限）、VLAN 与虚拟化重点场景（浏览器跨不到 VLAN，未覆盖诚实列出；宿主机/VM/容器/VDI 只读导入）。只检测你拥有或已获授权的范围；只读检测，修补先预览批准。

## English summary
ShieldPosture HK: one-click scan of all added/imported assets, health score, vulnerability list (CVE/CVSS/KEV/EPSS), patch plan, cloud checklist, AI analysis (free local rules; optional up to 5 bring-your-own agents, local/free first). v1.5.0 adds Operations (coverage/SLA/shadow IT/exposure/SBOM-lite/weekly summary), a multi-source vulnerability DB (KEV/EPSS/HKCERT fetched by the central server; NVD/OSV/GHSA/MSRC/Ubuntu/Red Hat parser + offline import; Debian labelled unverified), a schedule & rate centre clamped to official limits, and VLAN + virtualization as a key scenario (a browser cannot cross VLANs; uncovered VLANs are listed honestly; hosts/VMs/containers/VDI are read-only import). Authorised scope only; read-only checks; approval before patching.

- Endpoint＋Patch 日期＋每部機健康卡＋IT 審計支援＋全面檢查清單＋報表庫（v1.6.1）：見 CHANGELOG 同 docs/UX_AUDIT.md。永不賣廣告。
