# 已知限制（誠實列明，v2.1.0）

## 檢測範圍
- 瀏覽器 WebApp 掃唔到內網所有設備；「一次過掃描」係編排已加入/已匯入/收集器回報資產，未覆蓋會列出點加入。
- 瀏覽器跨唔到 VLAN/網段；每網絡要收集器、授權 trunk 或防火牆/AP 唯讀申報。
- 唯讀檢測，唔自動修補/安裝/改設定；修補要負責人批准、備份、預覽。
- 評分係本機規則估算，唔係專業審計、唔係認證、唔保證冇漏洞。
- 唔係 SOC/24 小時監控/即時入侵偵測；異常提示係開程式時嘅本機統計。
- 只可檢測自己擁有或已獲書面授權嘅網絡/設備/帳戶；唔提供入侵、漏洞利用、密碼爆破、繞過登入/加密。
- 唔監控員工/學生/院友內容；唔收集密碼、WiFi 密碼、憑證（憑證內部不流出、預設唔儲存）。

## 資料與情報
- 收集器取唔到嘅項目標 `null`（唔知），要人手補；申報資料準確度由機構負責。
- 廠商公告：部分廠商無官方 feed，只能訂閱+手動匯入；未核實渠道標示未接入，唔扮自動。瀏覽器 CORS 唔保證直連 feed，中央機/手動匯入較可靠。
- 公告比對靠型號/版本申報；版本唔清會標「要確認」，唔斷言受影響。
- 預算、成熟度、評分都係估算/自我評估，唔係報價或合規結論。
- AI 問答係本機規則+可選自帶 Agent（最多 5 個，本地/免費優先，Key 只存裝置、匯出剔除）；無 Key 本機照用。AI 只建議唔自動執行。
- ICS 日曆標題通用化；中央訂閱連結公開會有私隱風險，唔建議。QR 標籤要機構自己內網地址先掃到狀態，唔好貼公眾地方。

## 未驗事項
真實 Windows/macOS 真機收集器、真雲端帳戶唯讀連線、真 AI Key 連線、真網絡/VLAN/hypervisor 環境、真 iPad Safari PWA/配對掃碼/朗讀質素、真千台設備環境、真廠商 feed 下載、商標/域名/社交正式查冊（Kenny 決定唔做，名稱風險自承，唔扮已清權）。Linux 收集器已喺 Ubuntu 實測；其餘以 mock/模擬測試為主。

## 平台與廣告
公開 GitHub + GitHub Pages 幫社會需要；唔放 Cloudflare；永不賣廣告（全版本、任何機構類型，冇廣告位/示範位/追蹤器）。暫不試點、唔收款；v2.0.0 後停加功能，等真實機構回饋先決定下一步。

## 简体中文要点
浏览器扫不到全部内网、跨不到 VLAN；只读不自动修补；评分是本机估算不是审计/认证；不是 SOC/24 小时监控；不监控员工学生院友、不收集密码。部分厂商无官方 feed 只能订阅加手动导入，未核实标示未接入。预算/成熟度是估算。真机/真云端/真 AI Key/真千台未验；商标查册未做不冒充清权。永不卖广告、不放 Cloudflare；v2.0.0 后停加功能等真实机构反馈。

## English key points
A browser cannot scan your whole LAN or cross VLANs; read-only checks, no auto-patching; scores are local estimates, not audits or certification; not a SOC or 24-hour monitoring; no monitoring of staff/students/residents and no password collection. Some vendors have no official feed (subscription + manual import; unverified channels labelled not connected). Budgets/maturity are estimates. Real Windows/macOS collectors, real cloud/AI-key connections and real 1,000-device estates are unverified; no trademark search has been done and none is claimed. Never any ads, not on Cloudflare; after v2.0.0 features freeze pending real institution feedback.

## v2.0.0 快速掃描／紀錄中心限制
- 瀏覽器 WebApp 本身探唔到內網、跨唔到 VLAN；快速掃描嘅網絡探測只由收集器喺機構內進行，WebApp 串流分析已匯入/清單數據。只掃授權私人網段，公開網段永不探測。
- 設備指紋係按埠/名稱/廠商推測，準確度係信心標示唔係證明；新設備提醒係「請確認」唔係斷言攻擊。
- 離線/最後出現時間靠收集器/匯入時間戳同完成掃描範圍；部分掃描冇出現唔證明設備離線。
- 紀錄中心靠本機/中央審計紀錄，唔係 SIEM/SOC；保留期同遮蔽由機構設定，匯出前請檢查。密碼/Key 永不入紀錄並自動清洗。
- Windows/macOS 收集器快速模式未經真機驗證（Linux 已實測）；真實網絡掃描準確度未驗。

## v2.1.0 漏洞庫更新限制
- 瀏覽器唔可以手動 set If-None-Match/If-Modified-Since（forbidden header），瀏覽器版靠 cache revalidation，完整條件請求要中央機；部分來源可能因 CORS 喺瀏覽器下載失敗，失敗會記錄並退避，舊資料保留，中央機/離線包後備。
- NVD 無 Key 速率上限 5 次/30 秒，每輪最多下載 5 頁（1000 條），大窗口要幾輪先追齊，游標會續傳；GitHub Advisory 未登入上限 60 次/小時。
- OSV 逐套件查詢會上傳套件名，刻意唔用；OSV/Ubuntu/Red Hat 深度資料仍靠批量檔/匯入/廠商 feed。Debian 直接授權未核實，標示未直接接入。
- 真實來源下載（CORS/機構網絡/速率）未喺真機構環境驗證；測試用 mock 回應驗證增量/304/退避/分頁邏輯。
