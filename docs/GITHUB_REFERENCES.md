# GitHub 參考項目（2026-12-19 核實快照，星數會變；只借鑑設計模式，唔抄程式碼）

| 項目 | 星數（快照） | 授權 | 用途 | 借鑑點 | 風險 |
|---|---|---|---|---|---|
| wazuh/wazuh | 約 18.3k | GPLv2 為主，engine AGPLv3 | SIEM/XDR、漏洞偵測、設定評估 | Agent 收集+比對 CVE、CIS 檢查分類 | 混合授權，嵌入前逐組件查 |
| zabbix/zabbix | 約 6.7k | AGPL-3.0 | 監測、自動發現、告警 | 資產發現/模板概念 | AGPL 服務義務 |
| netdata/netdata | 約 81.9k | Agent GPLv3+，UI NCUL1 | 每秒監測、ML 異常 | 零設定儀表板、健康燈 | UI 閉源條款 |
| grafana/grafana | 78,611（約2026-12中） | AGPLv3 | 視覺化/告警 | 趨勢圖/儀表板排版 | AGPL |
| prometheus/prometheus | 68,426（約2026-12中） | Apache-2.0 | 時序指標/告警 | 指標模型 | 需組裝生態 |
| greenbone/openvas-scanner 等 | scanner 約4,957、gvmd 約387 | 組件各異 GPL/AGPL，Community Feed ODbL | 漏洞掃描 | 掃描報告/合規結構 | Feed 授權分開 |
| aquasecurity/trivy | 40,934（約2026-12中） | Apache-2.0 | 容器/檔案 CVE 掃描 | 本機掃描+SBOM | 漏洞庫下載更新 |
| prowler-cloud/prowler | 約15,416–15,476 | Apache-2.0 | 多雲 CSPM 唯讀檢查 | 雲檢查清單分類 | 需雲唯讀憑證 |
| projectdiscovery/nuclei | 33,880（約2026-12中） | MIT（引擎+範本） | 模板化漏洞檢查 | 檢查模板概念 | **只可掃自己/獲授權目標**；唔整合利用型模板 |
| librenms/librenms | 5,065 | GPL-3.0-or-later+例外 | SNMP 網絡監測 | 網絡圖/設備清單 | 需 PHP/MySQL |
| nccgroup/ScoutSuite | 7,910；最後發版 2024-05-10 | GPL-2.0 | 多雲審計報告 | HTML 報告格式 | 活躍度風險高，唔作核心引擎 |

整合任何開源程式碼前逐個安全及授權檢查（可疑網絡連線、私人資料讀取、額外 API Key），有疑慮停低報告。本產品 v1.0.0 零第三方依賴，冇抄任何項目程式碼。

## 简体中文要点 / English key points
本文件繁体中文为正本；核心原则：只读检测、修补先批准、资料只存本机/内网、永不卖广告、诚实标示未验事项。This document is authoritative in Traditional Chinese; core principles: read-only checks, approval before patching, data stays local/intranet, never any ads, unverified items labelled honestly. 界面本身繁/简/英三语齐全即时切换。The app UI itself is fully trilingual (Traditional/Simplified/English) with instant switching.
