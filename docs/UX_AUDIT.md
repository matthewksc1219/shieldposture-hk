# UX 全面審核（v1.6.1，以使用者為本）

| 項目 | 審核結果 | 修正 |
|---|---|---|
| 首屏 3 秒明 | 中心卡排先，健康分/一鍵/頭3件分散 | 首屏改：健康分 → 一鍵全面檢查 → 最重要 3 件；其餘入「更多資料」摺疊 |
| 一般模式寬鬆大字大掣 | 已有 52px+ 按鈕、字體三檔 | 健康卡大卡、手機 scan 掣加大 |
| 功能分組收起唔卡片牆 | 首屏卡片多 | details 摺疊次要卡 |
| 術語即時解釋 | 已有術語表 | 健康卡用白話標籤+扣分原因 |
| 錯誤訊息講人話 | 已有 | 空狀態加下一步引導 |
| 載入骨架 | 無 | index 加 skeleton，減少動畫模式停動畫 |
| 手機拇指熱區 | 分頁喺頂 | 手機分頁 sticky 底部 + safe-area |
| iPad 橫直向 | 已有 media query | 健康卡 auto-fit grid，截圖驗證 |
| 深色模式 | 已有 | 深色 banner 對比修正 |
| WCAG 對比/鍵盤/螢幕閱讀 | focus outline 已有 | muted 文字加深至 #38525f；進度條 aria；按鈕 min-height |
| 長者/SEN 低刺激 | 大字/高對比/減少動畫已有 | 骨架動畫可停、pop-up 低刺激照舊 |
| 效能 | 資產分頁已有 | 健康卡只顯示最差 10 部 |
| 空狀態引導 | 部分 | 無電腦/無報表時俾下一步 |

逐頁三尺寸（手機 390 / iPad 820 / 桌面 1280）截圖：health、checklist、home，見 screenshots/。
未驗：真 iPad Safari、真螢幕閱讀器（VoiceOver/NVDA）需真機。

## 简体中文要点 / English key points
本文件繁体中文为正本；核心原则：只读检测、修补先批准、资料只存本机/内网、永不卖广告、诚实标示未验事项。This document is authoritative in Traditional Chinese; core principles: read-only checks, approval before patching, data stays local/intranet, never any ads, unverified items labelled honestly. 界面本身繁/简/英三语齐全即时切换。The app UI itself is fully trilingual (Traditional/Simplified/English) with instant switching.
