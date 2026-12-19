# 跨裝置配合 Cross-device（v1.4.0）

有時用電腦、有時用 iPad／手機，三種方式揀一種。程式內「跨裝置」頁有逐步引導。

## A. 機構內網中央伺服器（推薦）

一部電腦做主機，iPad／手機連同一內網，同一份資料即時同步。

1. 電腦啟動中央伺服器：`python3 server/central_server.py`（首次建立管理員帳戶）。
2. 電腦開守網安檢 →「跨裝置」頁 → 登入中央伺服器 →「產生配對碼」。
   配對碼 10 分鐘有效、只用一次，畫面同時顯示 QR。
3. iPad 相機掃 QR（自動填配對碼）或手動入碼，輸入同一帳戶同密碼配對。
4. 之後同一帳戶邊部機登入都係同一權限；閒置 15 分鐘自動上鎖。
5. 「已配對裝置」清單睇名稱／類型／最後見到，唔用嘅裝置可撤銷
   （撤銷即時踢走該裝置工作階段，之後登入會被拒）。新裝置登入有審計紀錄。

同步：資料有版本號。離線改動排隊，回內網自動補同步；
若期間另一部裝置改過，唔會靜默覆蓋——畫面俾用戶揀保留邊份。
同步狀態（邊部機／版本／最後同步／未同步改動數）喺「跨裝置」頁頂一目了然。

## B. 單機 PWA（各裝置獨立）

每部裝置加入主畫面自己用，資料各存各，唔自動同步。適合個人試用。
- iPad／iPhone Safari：分享 →「加入主畫面」。
- Android Chrome：選單 ⋮ →「加入主畫面／安裝」。
- 離線可用：睇已存資料、教學、報告、排隊改動。
  離線唔可用：中央同步、漏洞情報更新、雲端檢查。

## C. 加密檔案接力（無中央機時）

「跨裝置」頁 → 入主密碼（最少 8 字元）→ 匯出加密接力檔
（AES-GCM-256 + PBKDF2-SHA256，主密碼唔入檔、唔上傳；
密碼／API Key 匯出前自動剔除）。
經 AirDrop／USB／機構共享碟傳去另一部機，入同一主密碼匯入：
先預覽差異（設備／房間／漏洞新增、改咗、冇咗），再揀
合併兩邊／用對方嗰份／保留自己。

注意：加密需要瀏覽器安全上下文（HTTPS／localhost／已安裝 PWA）。
經內網 HTTP 地址開嘅頁面可能唔支援加密，程式會誠實提示；
請喺電腦匯出加密檔再傳，唔好傳未加密檔。

## 角色配合範例

- IT：電腦做掃描、修補跟進、產生配對碼（鍵盤 Alt+1…9 切分頁）。
- 管理層：iPad 睇綜合安全中心同報告（觸控大掣、直橫屏版面）。
- 職員：手機睇自己待辦同教學。

## 安全界線

- 只限機構內網，唔好將中央伺服器公開到互聯網。
- 唔經第三方雲同步敏感掃描資料。如自選用雲碟傳接力檔，
  只傳加密檔、用強主密碼，主密碼唔好同檔案放埋一齊。
- 配對碼只存雜湊、限時單次用；裝置可撤銷；登入／配對／撤銷／衝突有審計。

---

# Cross-device (English summary)

Three ways to use a computer and an iPad/phone together; the in-app
"Devices" tab guides each step.

- **A. Intranet central server (recommended):** one computer hosts,
  iPad/phone join the same intranet, scan the QR / enter the one-time
  pairing code (10 minutes, single use), sign in with the same account
  and permissions. Data is versioned; offline edits queue and sync back;
  conflicts ask the user, never silently overwrite. Paired devices can
  be revoked; new-device sign-ins are audited; 15-minute idle lock.
- **B. Standalone PWA:** add to home screen per device; copies stay
  separate and do not auto-sync. Offline: view data, tutorials, reports,
  queue edits. Not offline: central sync, intel updates, cloud checks.
- **C. Encrypted relay file:** master-password encrypted export
  (AES-GCM-256 + PBKDF2; secrets stripped before encryption; password
  never in the file), passed via AirDrop/USB/shared drive, with a diff
  preview and merge / theirs / mine choice on import. Encryption needs
  a secure browser context; plain intranet HTTP may not support it and
  the app says so honestly.

Security: intranet only, never expose the server to the internet, no
third-party cloud sync of sensitive scan data. If you choose a cloud
drive for the relay file, send only the encrypted file with a strong
master password kept separate.

---

# 跨装置配合（简体要点）

- **A. 机构内网中央服务器（推荐）**：一台电脑做主机，iPad/手机连同一内网，
  扫 QR 或输入一次性配对码（10 分钟、只用一次），同一账户同一权限，
  同一份资料实时同步。离线改动排队，回内网自动补同步；冲突由用户选择，
  不静默覆盖。已配对装置可撤销，新装置登录有审计，闲置 15 分钟上锁。
- **B. 单机 PWA**：每台装置加入主画面，资料各存各，不自动同步，适合个人试用。
- **C. 加密文件接力**：主密码加密导出（AES-GCM-256，密码/Key 自动剔除），
  经 AirDrop/USB/共享盘传递，导入前预览差异，选合并/用对方/保留自己。
- 安全：只限内网，不公开互联网，不经第三方云同步敏感扫描资料；
  云盘只传加密文件并用强主密码。
