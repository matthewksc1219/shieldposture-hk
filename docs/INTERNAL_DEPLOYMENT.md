# 機構內部部署指南 Internal Deployment

定位：**機構內部用嘅漏洞檢查（Vulnerability Check）工具**，簡單易用最高優先。唔係滲透測試，唔入侵、唔利用漏洞、唔爆破。

## 部署方式（唔使公開上網）
1. **本機直接開**：將成個資料夾放機構內部電腦/檔案伺服器，開 `index.html` 就用得，離線可用。
2. **內聯網（Intranet）**：放機構內部 Web 伺服器（IIS/Nginx/Apache 靜態檔案即可，零後端、零資料庫），員工用內網網址開。唔好公開到互聯網，唔放 Cloudflare。
3. **GitHub 私人倉庫只係源碼存放**，唔等於公開部署；更新時由 IT 管理員下載新版再放返內網。

資料只存使用者裝置 localStorage，唔上傳第三方。報告喺本機生成下載。

## 角色分工
| 角色 | 睇咩 | 做咩 |
|---|---|---|
| 老闆/管理層 | 健康分、簡單報告 | 每月會議睇趨勢、批預算 |
| IT 管理員 | 全部（進階模式） | 管資產、掃描、修補計劃、指派部門/負責人/到期日 |
| 一般員工 | 自己部機要做咩 | 跟修補清單做或交畀 IT |

修補跟進狀態：未修/修緊/已修/接受風險（要填理由）；逾期自動標示。

## 員工私隱界線
只查公司設備保安狀態（版本/更新/設定/開放埠），**唔監察員工內容、唔睇檔案內容、唔記錄打字/畫面**。BYOD 私人設備要員工同意先加入。掃描前用 `EMPLOYEE_NOTICE.md` 範本通知員工。

## 憑證保安（驗收門檻）
- 密碼/Key 只喺機構內部裝置輸入同使用，絕不流出：唔上傳外部伺服器、唔傳雲端 AI（AI 只收匿名彙總）、唔入報告/日誌/匯出/GitHub/聊天，匯出自動剔除（有測試證明）。
- 預設唔儲存：只留今次掃描記憶體，用完/閂程式即清除。絕不明文存 localStorage/設定檔；要記住只可經 OS 憑證庫（Windows Credential Manager/macOS Keychain/Linux Secret Service）或主密碼加密保險庫，做唔到就停用記住功能。
- 用專用唯讀檢測帳戶（最小權限，唔用個人管理員/老闆帳戶）+ MFA，掃描完可停用/改密碼。
- 唔使密碼嘅檢查唔要求入密碼（非認證優先）；認證檢查係可選加強，經本機收集器喺機構內部執行，WebApp 只接收結果，唔會拎密碼登入內網設備。
- 收集器本機遮罩輸入（Get-Credential/getpass），唔寫入腳本、唔入指令列參數/輸出 JSON。

## 廣告決定
機構內部工具**永不賣廣告**——免費版/付費版/任何機構類型都冇廣告、冇廣告示範位、冇去廣告開關、冇廣告追蹤程式碼。設計原則：唔用機構資料賺廣告錢，避免員工混淆。

## 每月節奏
每日睇 KEV（5 分鐘）；每週全掃；每月出簡單版報告畀管理層會議 + IT 跟進清單（專業版/修補跟進報告）。

## 简体中文要点 / English key points
本文件繁体中文为正本；核心原则：只读检测、修补先批准、资料只存本机/内网、永不卖广告、诚实标示未验事项。This document is authoritative in Traditional Chinese; core principles: read-only checks, approval before patching, data stays local/intranet, never any ads, unverified items labelled honestly. 界面本身繁/简/英三语齐全即时切换。The app UI itself is fully trilingual (Traditional/Simplified/English) with instant switching.
