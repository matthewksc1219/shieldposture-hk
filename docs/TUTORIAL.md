# 使用者教學（v1.5.0）
程式內「教學中心」：首次互動導覽（逐步、隨時跳過/重睇）、按角色路徑（管理層/IT管理員/一般員工/義工）、
按機構情境（公司/學校/院舍/NGO/教會）、9 張任務卡（第一次掃描、加設備歸房、睇報告、更新流程、WiFi檢測、
AI顧問、中央伺服器、電腦+iPad 點配合、虛擬化點查）大字步驟+預計時間+完成勾選+廣東話朗讀；練習模式用示範數據唔影響真資料；
FAQ 搜尋（密碼流出、掃描整壞、紅燈、更新還原等）+出事求助清單；教學可列印/匯出 HTML/Markdown（三語介面）。
教學只教防守，唔教攻擊/破密。
## IT 管理員快速上手（15 分鐘）
1. 揀機構類型同角色，確認授權。2. 匯入收集器結果或手動加設備並歸房。3. 一鍵全掃睇綜合安全中心。
4. 防護中心設定定時備份（頻率/時間/保留代數/3-2-1位置/負責人）、帳戶 MFA 清單。
5. 統一待辦指派負責人到期日；報告簡單版畀管理層、專業版自己跟。

## 電腦+iPad 點配合（v1.4.0 任務卡）
1. 推薦機構內網一部電腦做中央主機，其他裝置掃 QR 登入同一份資料。
2. 電腦「跨裝置」頁產生配對碼，iPad 掃碼或入碼配對（10 分鐘、只用一次）。
3. 離線改動排隊，回內網自動補同步；衝突俾用戶揀，唔靜默覆蓋。詳見 docs/CROSS_DEVICE.md。

## 虛擬化點查（v1.5.0 任務卡，重點場景）
1. 喺「營運跟進」虛擬化專區匯入宿主機/VM 清單（Hyper-V/ESXi/Proxmox/XCP-ng CSV/JSON 範本），憑證唔入程式、只留機構內部。
2. 睇宿主機版本/過支援期、管理介面暴露、快照年齡（快照唔係備份）、VM 定時備份、無人認領/長期關機/測試 VM、單一宿主機風險。
3. 修補跟安全更新流程：備份、先試一部、非繁忙時間、覆檢；唔自動改 VM 設定。VLAN 界線同匯入格式見 docs/VLAN_VIRTUALIZATION.md。

## 简体中文要点
9 张任务卡，新增「虚拟化怎么查」：导入宿主机/VM 清单（凭据不入程式）、看支援期/管理暴露/快照/备份/蔓延、跟安全更新流程修补，不自动改 VM 设置。

## English summary
Nine task cards, including “How to check virtualization”: import host/VM lists (credentials never enter the app), review support/exposure/snapshots/backups/sprawl, and patch via the safe update flow without auto-changing VM settings.
