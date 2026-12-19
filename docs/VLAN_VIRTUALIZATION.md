# VLAN 與虛擬化（v1.5.0，重點場景）

守網安檢把 **server virtualisation（伺服器虛擬化）** 列為重點場景：越來越多機構用一部宿主機承載多個 VM，宿主機一有事，上面所有服務一齊受影響。VLAN 分網同虛擬化要一齊睇：VM 屬於邊個宿主機、邊間房、邊個 VLAN、邊個 vSwitch/port group，要一眼睇清。

## 誠實界線（先講清）
- **瀏覽器本身跨唔到 VLAN**，亦唔會登入 hypervisor。程式唔扮掃到未覆蓋範圍。
- 覆蓋方法（揀適合機構嘅）：
  1. 每個 VLAN 放一部收集器（或一部已授權設備）回報清單；
  2. 中央機經授權 trunk 接入（只限機構自己網絡、書面授權）；
  3. 防火牆/交換器唯讀規則申報或匯出後匯入；
  4. Hypervisor 唯讀角色匯出宿主機/VM 清單（CSV/JSON）後匯入。
- 未覆蓋 VLAN 會喺「營運跟進」同報告列出，並寫明點加入。
- 全部唯讀/匯入/申報：**唔自動改 VM 設定、唔自動開關機、唔自動修補**。憑證只喺機構內部輸入同保存，唔貼入本程式、唔上傳、唔入報告/匯出/GitHub。
- 收集器可以裝入 VM 內，同實體機一樣查更新、防火牆、加密、備份。

## VLAN
- 資產欄位：`vlanId`、`vlanName`、`subnet`（收集器/CSV/手動加入都可帶）。
- 「營運跟進」VLAN 表：每 VLAN 設備數、覆蓋率、健康分、有冇收集器；未覆蓋紅燈加加入方法。
- 網絡圖可按 VLAN 篩選（同全部/單房間/單樓層視圖並存）；外連標明去邊個 VLAN。
- 隔離檢查清單：訪客/學生/院友、IoT/打印、伺服器、職員分網；跨 VLAN 規則要申報，未申報 allow 規則會提示。
- VLAN 清單 CSV 範本可喺程式下載；格式：`id,name,subnet,purpose,collector`。

## 虛擬化專區
支援宿主機：**Hyper-V、VMware ESXi、Proxmox VE、XCP-ng**（另可申報 KVM/雲端/其他）；VM、VDI 虛擬桌面、容器/Docker/Kubernetes 清單匯入。
- 宿主機：版本、支援到期（過期/180 日內提示）、hypervisor 修補提醒（連安全更新流程，絕不自動安裝）、管理介面暴露檢查（vCenter/ESXi/Hyper-V/Proxmox 管理埠唔應對外，只限管理 VLAN/VPN + MFA + 來源 IP）。
- VM 清單與蔓延檢查：無人認領、長期關機、測試 VM、找不到宿主機。
- 快照年齡警告（>30 日）：**快照唔係備份**；VM 定時備份覆蓋同最後成功時間。
- 單一宿主機承載關鍵系統風險提示：考慮第二宿主機/HA/離線備份。
- VM 網絡分段：vSwitch/port group 對應 VLAN，喺清單同網絡圖（宿主機→VM 連線）顯示；VM 可歸房、歸 VLAN。
- 容器：映像名稱/年齡（>180 日提示更新基礎映像、重建、掃描）、負責人。
- VDI：虛擬桌面申報，計入 VM 清單跟進備份/快照/負責人。
- 雲端 VM 沿用雲端唯讀檢查（最小權限唯讀角色 + MFA）。

## 匯入範本
程式「營運跟進 → 虛擬化專區」可下載 Hyper-V / VMware ESXi / Proxmox / XCP-ng / 容器 CSV 範本，欄位包括：
`id,name,type,os,version,host,room,vlanId,vlanName,subnet,hostId,hypervisor,hypervisorVersion,supportUntil,powerState,owner,critical,testVm,snapshotAgeDays,backupScheduled,lastBackup,managementExposed,vswitch,portGroup,image,imageAgeDays,lastSeen,updates,firewall,antivirus,encryption,backup,mfa,openPorts,eol`
亦可匯入 JSON（`assets`/`hosts`/`vms`/`containers` 陣列，可帶 `vlans`/`vlanRules`）。匯入只讀解析，合併去重靠 `id`，保留已有歸房。

## 教學與報告
- 教學中心任務卡：「虛擬化點查」（匯入清單 → 睇宿主機/快照/備份/無人認領 → 安全更新流程）。
- 三種報告加「VLAN 一覽」同「虛擬化一覽」；遮蔽模式會遮蔽名稱/網段。

---

## 简体中文要点
虚拟化是重点场景。浏览器跨不到 VLAN，也不会登录 hypervisor；覆盖靠每 VLAN 收集器、授权 trunk、防火墙只读规则申报或 hypervisor 只读导出，未覆盖 VLAN 会列明怎么加入。宿主机（Hyper-V/ESXi/Proxmox/XCP-ng）版本与支援到期、管理界面暴露、VM 蔓延（无人认领/长期关机/测试 VM）、快照年龄（快照不是备份）、VM 定时备份、单一宿主机关键系统风险、vSwitch/port group 对应 VLAN、容器映像过期、VDI 申报，全部只读导入/申报，凭据只留机构内部，不自动改 VM 设置。

## English summary
Virtualization is a key scenario. A browser cannot cross VLANs or log into hypervisors; coverage comes from a collector per VLAN, an authorised trunk, firewall read-only rule declarations, or hypervisor read-only exports — uncovered VLANs are listed with how to join. Hosts (Hyper-V/ESXi/Proxmox/XCP-ng) version and end-of-support, management-interface exposure, VM sprawl (unclaimed/long-off/test VMs), snapshot age (a snapshot is not a backup), scheduled VM backups, single-host critical-system risk, vSwitch/port-group to VLAN mapping, container image age and VDI declarations are all read-only import/declaration. Credentials stay inside the institution; VM settings are never auto-changed.
