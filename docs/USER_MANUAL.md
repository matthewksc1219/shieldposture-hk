# 用戶手冊 User Manual（繁體核心，簡/英摘要）

## 一般模式（新手/長者）
1. 首次開啟完成授權確認（只查自己或獲授權嘅設備）。
2. 首屏撳大掣「一次過掃描所有漏洞」。未有資料：先「載入示範資料」試下，或者匯入收集器結果/手動加入設備。
3. 掃描有進度（第幾步/共幾步），可暫停/取消；查唔到嘅項目會標示原因，唔會停晒。
4. 睇總結：健康分、嚴重/高/中/低數目、最重要頭幾件事（點修、要幾耐、要唔要重啟）、未覆蓋清單。
5. 撳「一鍵生成修補計劃」→ 分批處理 → 備份 → 勾批准 → 跟指令自行修補 → 覆檢清單。

## 進階模式
資產表、漏洞篩選（CVSS/KEV）、掃描範圍/深度（快速/全面/自訂）、定期全掃建議（每日/每週）、掃描歷史前後對比（新/已修復/持續）、網絡清單、雲端檢查清單（Azure/AWS/GCP/Cloudflare/GitHub 唯讀核對）、AI Agent 設定（最多 5 個，本地→免費→付費）、報告匯出 HTML/Markdown/JSON/CSV（剔除 Key）。

## AI 分析
無 Key：本機規則分析，零上傳。有 Key/本地模型：送出前預覽匿名彙總（只有數量統計），逐次同意先送；額度用完自動降級本機，唔彈付費升級。Key 只存工作階段，費用自付。

## 節奏建議
每日睇 KEV 新增（5 分鐘）；每週全掃一次；每月全盤覆檢+備份還原測試。

## 简体摘要
一般模式：授权确认→按大按钮「一次过扫描所有漏洞」→看总结与未覆盖清单→生成修补计划→备份、批准、自行修补、覆检。进阶模式可自选范围/深度、看历史对比、云端清单、AI 设置与报告导出。

## English summary
General mode: authorisation check → tap "Scan all vulnerabilities at once" → read the summary and uncovered list → generate the patch plan → back up, approve, patch yourself, re-check. Advanced mode adds scope/depth, history comparison, cloud checklist, AI agents and report export.
