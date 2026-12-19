# 收集器說明 Collectors

三個唯讀收集器，喺你自己部機運行，產生 JSON 匯入 WebApp。**先睇腳本內容，先運行。** 唔改系統、唔上傳、唔需要管理員權限（部分項目冇權限會如實標 `null`＝唔知，唔估）。

| 平台 | 指令 | 收集內容 |
|---|---|---|
| Windows | `powershell -ExecutionPolicy Bypass -File collectors\Collect-Windows.ps1` | OS 版本/build、最後更新日期提示、Defender 即時保護、防火牆三個 profile、BitLocker、本機聆聽埠、已安裝軟件數量（唔匯出名單） |
| Linux | `python3 collectors/collect_linux.py` | 發行版/版本、kernel、聆聽埠（/proc）、防火牆提示（ufw/firewalld/nft/iptables）、ClamAV 存在提示、LUKS 加密提示、套件數量、更新提示（只讀本機快取，唔刷新唔安裝） |
| macOS | `sh collectors/collect_macos.sh` | macOS 版本、FileVault、應用防火牆、聆聽埠 |

取唔到/唔可靠嘅項目（備份、MFA、部分防毒狀態）標 `null`，喺 WebApp 手動補。JSON 入面有主機名同開放埠，屬敏感資料，匯入前先檢視，唔好隨便分享。
Linux 收集器已喺 Ubuntu 24.04 實測；Windows/macOS 真機未驗（見 README 未驗事項）。

## 網絡標籤（v1.6.0 多網絡）
收集器可加網絡標籤講明屬邊個機構網絡：Linux `python3 collectors/collect_linux.py out.json net-lan-staff`；Windows `-NetworkLabel net-lan-staff`；macOS `sh collectors/collect_macos.sh out.json net-wifi-staff`。WiFi 只讀 SSID/BSSID/加密/頻道/訊號，唔收集 WiFi 密碼。

## Endpoint / Patch 日期 / 健康（v1.6.1）
- Windows：Security Center 防毒產品、Defender 即時保護+病毒碼日期、Get-HotFix KB 歷史日期、磁碟/記憶體/CPU/開機日數。授權到期要喺程式申報。
- Linux：ClamAV/EDR 工具偵測+病毒碼檔日期、dpkg.log patch 日期、磁碟/記憶體/開機日數。
- macOS：XProtect/第三方 AV app、softwareupdate 歷史、磁碟/電池健康/開機日數。
全部唯讀，唔自動安裝 patch，唔收集密碼。

## 简体中文要点 / English key points
本文件繁体中文为正本；核心原则：只读检测、修补先批准、资料只存本机/内网、永不卖广告、诚实标示未验事项。This document is authoritative in Traditional Chinese; core principles: read-only checks, approval before patching, data stays local/intranet, never any ads, unverified items labelled honestly. 界面本身繁/简/英三语齐全即时切换。The app UI itself is fully trilingual (Traditional/Simplified/English) with instant switching.
