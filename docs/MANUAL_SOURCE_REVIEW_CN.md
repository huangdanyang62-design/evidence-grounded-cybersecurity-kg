# 人工来源核验操作清单

机器已核对十条候选的冻结 JSON、图谱节点和逐字段证据。Huang Danyang 于 2026-11-17 确认十条人工核验均通过。确认表为 `docs/manual_source_check_Huang_Danyang_CONFIRMED.csv`，原候选表保留。

1. 在浏览器打开表中官方 URL，按 CVE 查找记录。该 URL 随上游更新，实验以本地冻结 JSON 为准。
2. 用编辑器打开 data/raw/known_exploited_vulnerabilities.json，按 CVE 精确搜索并确认下表的 JSON Pointer。
3. 在程序的 Source Evidence 页面选同一 CVE，展开原始 JSON。比较下表列出的每个原始字段和值，再在证据表对比字段、指针及快照哈希。
4. 在 docs/manual_source_check.csv 对应行填写实际观察值、姓名和日期。逐项一致时填 Confirmed，有差异填 Mismatch，无法确认填 Unresolved 并写明原因。尚未执行时保留 Pending。
5. 对于空 CWE 列表，确认没有对应的 HAS_CWE 边。对 Multiple Products 核对原名及集合标记。区分 Known 和 Unknown。

官方 URL：https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json

冻结 JSON SHA-256：`4028ec035856331a717d3305e87e45be37d400fc500da34a5464f05fc2773764`

| CVE | JSON Pointer | 逐字段预期值 | 机器 | 人工 |
|---|---|---|---|---|
| CVE-2026-123039 | `/vulnerabilities/1` | `{"cwes": ["CWE-732", "CWE-862"], "knownRansomwareCampaignUse": "Unknown", "product": "Multiple Products", "vendorProject": "Check Point"}` | Pass | Pass |
| CVE-2026-111560 | `/vulnerabilities/5` | `{"cwes": ["CWE-78"], "knownRansomwareCampaignUse": "Unknown", "product": "Multiple Products", "vendorProject": "Barracuda Networks"}` | Pass | Pass |
| CVE-2026-53362 | `/vulnerabilities/97` | `{"cwes": [], "knownRansomwareCampaignUse": "Unknown", "product": "Kernel", "vendorProject": "Linux"}` | Pass | Pass |
| CVE-2026-59310 | `/vulnerabilities/112` | `{"cwes": ["CWE-22"], "knownRansomwareCampaignUse": "Known", "product": "VMware vCenter", "vendorProject": "Broadcom"}` | Pass | Pass |
| CVE-2026-114713 | `/vulnerabilities/0` | `{"cwes": ["CWE-140"], "knownRansomwareCampaignUse": "Unknown", "product": "UnrealIRCd", "vendorProject": "UnrealIRCd"}` | Pass | Pass |
| CVE-2026-124194 | `/vulnerabilities/2` | `{"cwes": ["CWE-356"], "product": "Office", "vendorProject": "Microsoft"}` | Pass | Pass |
| CVE-2026-111793 | `/vulnerabilities/3` | `{"cwes": ["CWE-669"], "product": "Webtop Media Transcoder", "vendorProject": "Openwave Messaging Limited"}` | Pass | Pass |
| CVE-2026-20320 | `/vulnerabilities/4` | `{"cwes": ["CWE-611"], "product": "BroadWorks", "vendorProject": "Cisco"}` | Pass | Pass |
| CVE-2026-116606 | `/vulnerabilities/6` | `{"cwes": ["CWE-288"], "product": "Barracuda Email Security Gateway (ESG)", "vendorProject": "Barracuda Networks"}` | Pass | Pass |
| CVE-2026-125350 | `/vulnerabilities/7` | `{"cwes": ["CWE-416"], "product": "Chromium", "vendorProject": "Google"}` | Pass | Pass |
