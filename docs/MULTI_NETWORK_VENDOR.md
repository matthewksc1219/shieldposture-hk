# 多網絡＋廠商公告中心（v1.6.0）

## 多個網絡點登記
- 「網絡圖」頁登記每個有線網段、每條 WAN 入口、每個 WiFi SSID：地點、樓層/房間、VLAN、網段、用途（職員/學生/訪客/院友/IoT/伺服器/財務/管理）、負責人、隔離狀態、收集器覆蓋。CSV 範本匯出/匯入。
- 逐網絡評分（設備健康、覆蓋率、最弱設備、發現項）再按設備/AP 數量加權彙總綜合分；最弱網絡突出顯示。
- 網絡圖可按網絡或 SSID 篩選；SSID↔VLAN 對照表；訪客網申報掂到內網或未隔離即警告（申報比對，唔係主動探測）。
- WiFi 逐 SSID 檢測：同名 mesh 多 AP 歸組唔重複扣分；收集器只讀 SSID/BSSID/加密/頻道/訊號，**唔收集 WiFi 密碼**。
- 定時檢測逐網絡排程；未覆蓋網絡誠實列出點加入（每網絡一部收集器、授權 trunk、或防火牆/AP 唯讀申報）。瀏覽器跨唔到網段/VLAN，唔扮掃到。
- 收集器可加網絡標籤：`collect_linux.py out.json net-lan-staff`、Windows `-NetworkLabel net-lan-staff`、macOS 第二參數；標籤只講明屬邊個機構網絡，唔好入 WiFi 密碼。

## 廠商公告中心（「營運跟進」頁）
- 登記表 17 個來源逐個核實官方渠道同授權（2026-12-19）：Microsoft MSRC、Google Chrome、Fortinet、Cisco、Synology、QNAP、Palo Alto、Ubiquiti、Ubuntu、Red Hat、HKCERT 有官方 RSS/API（解析器+中央機/手動匯入，瀏覽器 CORS 唔保證直連，唔扮自動）；Apple、Google Android、Adobe 官方電郵/公告頁訂閱+手動匯入；VMware/Broadcom、TP-Link、Debian 未核實標示未直接接入。
- 按資產清單建議訂閱邊啲廠商（HKCERT 香港機構必跟）；訂閱教學+官方連結，唔收集訂閱帳戶密碼。
- 只下載公告、喺本機比對型號/版本，**資產清單唔上傳**；公告標來源/日期/受影響型號/修補版本/官方連結；版本比對分「受影響/要確認/已修補或更新」。
- 重要又同機構有關先智能 pop-up（合併去重、安靜時段、每日上限、永不彈廣告）；更新頻率守官方 rate limit（最短間隔夾住）。
- 系統更新渠道同 HKCERT 一併喺中心跟進；無 feed 廠商用訂閱電郵教學+手動匯入（RSS/Atom/CSAF/JSON/CSV/文字）。

## 简体中文要点
多网络：逐个登记有线网段、多条 WAN、多个 WiFi SSID（地点/VLAN/用途/负责人），逐网络评分再汇总，网络图按网络/SSID 筛选，访客网未隔离警告，mesh 同名归组，不收集 WiFi 密码，未覆盖诚实列出如何加入。厂商公告中心：17 个官方渠道逐个核实，未核实标示未接入；按资产建议订阅；只下载公告本机比对，资产不上传；重要且相关才提醒。

## English key points
Multi-network: register each wired segment, WAN entrance and WiFi SSID (site/VLAN/purpose/owner), score per network then aggregate, filter the diagram by network/SSID, guest-network isolation warnings, mesh APs grouped by SSID, no WiFi passwords collected, uncovered networks listed honestly with how to join. Vendor advisory centre: 17 official channels verified individually, unverified ones labelled not connected; subscription recommendations from your inventory; advisories are downloaded for local matching only — assets are never uploaded; pop-ups only when important and relevant.
