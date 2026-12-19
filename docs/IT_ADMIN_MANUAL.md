# IT 管理員手冊

## 首次設定（5 分鐘）
1. 內網部署（見 INTERNAL_DEPLOYMENT.md），先發 EMPLOYEE_NOTICE.md 通知員工。
2. 開程式完成授權確認 + 引導精靈（揀 IT 管理員）。
3. 每部機運行收集器（先睇腳本內容）匯入 JSON；路由器/雲端手動加入或做雲端檢查清單。
4. 撳「一次過掃描所有漏洞」，睇未覆蓋清單補齊資產。

## 日常運作
- 每週全掃；每日睇 CISA KEV 新增；每月簡單報告畀管理層 + 修補跟進報告開會。
- 修補計劃分批（24–72 小時/1–2 星期/1 個月），指派部門/負責人/到期日，跟進狀態未修/修緊/已修/接受風險（填理由）。
- 誤報標記要填理由，報告照列明，唔好靜靜雞刪走。
- 修補前備份/還原點，預覽影響，批准先執行；修完 rescan 驗證。

## 憑證處理
專用唯讀檢測帳戶 + MFA，唔用個人管理員/老闆帳戶；密碼只留記憶體、用完清除、絕不明文儲存、唔入報告/日誌/匯出/GitHub；掃描完可停用/改密碼。非認證檢查優先，認證檢查經本機收集器執行。

## 漏洞情報更新
跟 VULN_SOURCES.md：NVD/CISA KEV/MSRC/Linux 公告/HKCERT，標來源日期，唔用來歷不明漏洞庫。

## 分房間管理（v1.1.0）
- 層級：地點/分店 → 樓層 → 房間 → 設備；房間有範本、負責部門/跟進人。雲端/網站自動歸「雲端」虛擬房間，未歸房入「未分配」區。
- 批量歸房：資產頁多選指派；收集器 JSON 可帶 rooms[] 同 asset.roomId；資產 CSV 可加 room/site/floor 欄，匯入自動建房同歸房；重新掃描/匯入保留原有歸房，新設備提示歸房。
- 房間健康：每房健康分、嚴重/高/中/低數、最差設備；簡單/專業/修補跟進報告均含每房間一覽，專業版資產列房間/地點/樓層。
- 圖表：全部模式按房間框分區（框有名稱、設備數、健康燈、房間分）；單房間/單樓層模式外連以虛線標明去邊間房/互聯網。進階拖設備入框歸房、拖框角改大小；匯出 PNG/SVG/PDF 可遮蔽。
- 房間清單 CSV 匯入匯出（room_id,room,site,floor,template,owner,asset_id,asset_name,host），只存機構內部，匯出剔除 Key/密碼。

## v1.3.0 防護中心同綜合安全中心
首屏綜合安全中心：健康分、八類紅黃綠、定時備份、帳戶/MFA、WiFi、雲端、即時資訊、AI頭5、逾期、事件；
管理層一頁/IT詳細切換，趨勢圖。統一待辦合併風險/備份漏備/帳戶/合規/事件，指派負責人到期日。
定時備份：每項指明每日/每週/每月、時間（學校放學後16:30/院舍夜更前21:30/NGO活動後18:30範本）、
保留代數、3-2-1位置至少一份離線、成功失敗紀錄、漏備紅燈、定期還原驗證；程式只排程提醒檢查紀錄，
唔存取複製機構檔案。帳戶檢查唔收集密碼；釣魚檢查本機唔開連結；合規清單唔代表認證。
定位誠實：定期檢查+即時資訊+待辦跟進，唔係 SOC/24小時監控/即時入侵偵測。

## 简体中文要点 / English key points
本文件繁体中文为正本；核心原则：只读检测、修补先批准、资料只存本机/内网、永不卖广告、诚实标示未验事项。This document is authoritative in Traditional Chinese; core principles: read-only checks, approval before patching, data stays local/intranet, never any ads, unverified items labelled honestly. 界面本身繁/简/英三语齐全即时切换。The app UI itself is fully trilingual (Traditional/Simplified/English) with instant switching.
