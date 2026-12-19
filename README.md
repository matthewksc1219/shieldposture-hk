# 守網安檢 ShieldPosture HK v1.3.0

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

## 測試
```bash
node tests/run-tests.js        # 核心邏輯/三語/私隱/全掃編排
python3 tests/browser_test.py  # 瀏覽器自測 + 三尺寸截圖（截圖只留本機）
python3 scripts/automate.py    # 一鍵流水線：測試→密鑰掃描→打包 SHA-256→manifest
```

## 未驗事項（誠實標示）
真實 Windows/macOS 真機收集器、真雲端帳戶唯讀連線、真 AI Key 連線、真網絡掃描準確度、商標/域名/社交正式查核、PWA 真機安裝與朗讀質素。Linux 收集器已喺 Ubuntu 24.04 實測運行。

---

## 简体中文简介
守网安检 ShieldPosture HK：一次过扫描所有漏洞（已加入/已导入资产）、健康分、漏洞清单、修补计划、云端检查、AI 分析（本机规则免费，可选最多 5 个自带 Agent，本地/免费优先）。只检测你拥有或已获授权的范围；只读检测，修补先预览批准。浏览器扫不到内网所有设备，未覆盖设备会诚实列出。

## English summary
ShieldPosture HK: one-click scan of all added/imported assets, health score, vulnerability list (CVE/CVSS/KEV format), patch plan, cloud checklist, AI analysis (free local rules; optional up to 5 bring-your-own agents, local/free first). Authorised scope only; read-only checks; approval before patching. A browser cannot scan your whole LAN — uncovered devices are listed honestly.
