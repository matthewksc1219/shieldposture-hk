# WebApp 三種用法 + 中央內網伺服器

守網安檢本身係 PWA WebApp。唔公開部署：倉庫維持 Private、唔放 Cloudflare。

## 1. 單機 WebApp（PWA）
瀏覽器開、可加入主畫面全螢幕、首次需網絡之後離線（service worker 快取 app shell）、資料只存裝置 localStorage。
- iPhone/iPad：Safari 分享 → 加入主畫面
- Android：Chrome 選單 → 加入主畫面/安裝應用程式
- 桌面：Chrome/Edge 網址列安裝圖示

## 2. 機構內網 WebApp（中央伺服器版多用戶）
一台機構內網機做中央（零依賴 Python 標準庫）：
```
python3 server/central_server.py --port 8765
```
- 首次啟動建立管理員帳戶（密碼本機輸入、PBKDF2 強雜湊儲存，唔明文）
- 啟動後顯示內網地址（例如 http://192.168.1.10:8765/），職員掃 QR 入：中央機開 `/qr.svg` 顯示 QR
- 多用戶角色：IT 管理員（全權+用戶管理）/管理層（全睇+審計）/員工（自己部門房間範圍）/義工（只睇自己範圍）
- 審計紀錄（登入/儲存/用戶管理）、閒置 15 分鐘自動上鎖、資料只存中央機 `server/data/`
- 中央機按排程與速率設定定時下載 CISA KEV + FIRST EPSS 每日 CSV + HKCERT RSS 情報派畀內網用戶（`/api/intel`，逐來源失敗保留舊資料、記錄上次成功），職員機唔使各自出外網；資產清單唔上傳。來源授權見 docs/VULN_SOURCES.md
- **警告：只限機構內網，唔好將連接埠公開到互聯網（唔好做 port forwarding）。**

## 3. 離線檔案版
zip 解壓開 `index.html` 都用到：掃描/報告/圖/顧問本機功能照用。
要伺服器/網絡先有：中央多用戶、情報自動下載、雲端直連。誠實標示，唔扮。

## 系統更新安全流程（摘要）
絕不自動安裝。備份/還原點 → 試一部非關鍵機 → 非繁忙時間（學校避上課、院舍避派藥交更、NGO 避活動）→ 更新 → 重啟後檢查 → 分批推廣 → 還原方法確認。更新前核對型號/版本/架構/語言/相容性/官方簽署 checksum，唔啱紅色停止；只用官方渠道。

## 跨裝置（v1.4.0）
電腦+iPad/手機配合（中央同步配對/單機 PWA/加密接力）見 docs/CROSS_DEVICE.md。

## 營運跟進 / VLAN / 虛擬化（v1.5.0）
「營運跟進」頁集中覆蓋率/SLA/影子 IT/暴露/SBOM-lite/每週摘要、漏洞庫健康、排程與速率中心、VLAN 同虛擬化專區。VLAN/虛擬化界線與匯入範本見 docs/VLAN_VIRTUALIZATION.md；排程設定經中央同步到各裝置，中央機排程跟設定執行，瀏覽器關閉唔保證背景執行。

## 定時檢測 job（v1.5.0）
中央伺服器每分鐘檢查排程，到時建立檢測 job（`GET /api/scan-jobs`、`POST /api/scan-jobs/run|claim|complete`，需登入及相應權限）；收集器/客戶端喺機構內領取、完成或回報失敗，失敗按重試間隔/上限再排。伺服器同時做本機情報比對摘要（資產數、相關 KEV、WiFi/雲端申報數）。漏檢狀態喺 API 同介面紅燈顯示。單機 PWA 瀏覽器關閉時唔會背景檢測。

## 简体中文要点 / English key points
本文件繁体中文为正本；核心原则：只读检测、修补先批准、资料只存本机/内网、永不卖广告、诚实标示未验事项。This document is authoritative in Traditional Chinese; core principles: read-only checks, approval before patching, data stays local/intranet, never any ads, unverified items labelled honestly. 界面本身繁/简/英三语齐全即时切换。The app UI itself is fully trilingual (Traditional/Simplified/English) with instant switching.
