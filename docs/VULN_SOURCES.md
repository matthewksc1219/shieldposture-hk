# 漏洞情報來源與更新機制

| 來源 | 官方連結 | 格式/更新 | 費用/條款要點 |
|---|---|---|---|
| NVD CVE/CVSS | https://nvd.nist.gov/ ，API https://services.nvd.nist.gov/rest/json/cves/2.0 | JSON API；無 Key 5 次/30 秒，有 Key 50 次/30 秒 | 免費；跟 NVD 使用條款標示來源 |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog ，JSON https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | 單一 JSON（約 1.9MB），工作日更新 | 免費，CC0 1.0；唔可用 CISA logo 暗示認可 |
| Microsoft MSRC | https://msrc.microsoft.com/update-guide | 每月 Patch Tuesday+緊急公告 | 免費查閱 |
| Ubuntu Security | https://ubuntu.com/security/notices | USN 公告 | 免費 |
| Debian Security | https://www.debian.org/security/ | DSA 公告 | 免費 |
| Red Hat Security | https://access.redhat.com/security/updates | RHSA 公告 | 免費查閱（部分內容需帳戶） |
| HKCERT | https://www.hkcert.org/ | 本地保安警報/建議 | 免費查閱 |

## 更新機制設計
- **每日**：下載 KEV JSON（本機比對資產軟件清單），新 KEV 優先處理；報告標示情報日期/新鮮度。
- **每週**：全掃前更新漏洞資料；NVD 按 CVE 逐個查 CVSS（快取，唔好爆 rate limit）。
- **每月**：跟 MSRC/Linux 公告核對更新狀態。
- **離線匯入**：內網唔上網時，由 IT 喺外部下載官方 JSON/公告，經內部渠道匯入；匯入格式見 WebApp（vulns 陣列：id/title/cvss/kev/assetIds/fix/url/source/date）。
- 唔填假 CVE/假分數；示範資料清楚標示；來源同日期寫入報告。
