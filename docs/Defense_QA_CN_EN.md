# Defense walkthrough / 课堂答辩
1. Explain the scope / 说明范围：CISA KEV entries only, not every vulnerability or installed exposure.
2. Show the frozen manifest / 展示快照：version, retrieval timestamp, SHA-256; no new download required.
3. Explain identity / 解释标识符：product key includes vendor; identical labels across vendors remain separate.
4. Run Q1 for Cisco / 三跳查询：LISTS, AFFECTED_BY, HAS_CWE. Missing CWE is retained as a partial path.
5. Inspect Q2 CWE-79 / 跨供应商：two paths converge on a weakness category, not a claim of identical flaws.
6. Run Q3 / 状态筛选：Known only; Unknown is not No; dueDate is the required-action deadline.
7. Trace one edge / 溯源：copy evidence ID, show JSON pointer, exact original values and snapshot hash.
8. Discuss an error / 异常处理：conflicting CVE duplicates quarantine every conflicting record; illegal CWE rejects a row. Full snapshot has no rejected records; fixtures test these cases.
9. Explain tests / 测试：show actual pytest log and identical reimport hashes. Automated tests do not replace human source review.
10. State limitations / 局限：Huang Danyang confirmed all ten human checks on 2026-11-17; source-label normalization is not corporate identity resolution. Task 2 will add supported Impact facts and evaluate against a human reference sample.

Q: Why a graph rather than a table? / 为什么图谱？
A: Explicit domain paths and evidence inspection; no claim that graphs outperform SQL for simple filtering.
Q: Did an LLM invent facts? / 模型生成事实了吗？
A: No. Codex assisted implementation; graph assertions come only from original structured fields.

三语演示 / Trilingual demonstration: 切换 中文、English、Русский，检查选中 CVE 与查询条件不变。Click a graph node to inspect source evidence, drag and pin it, pause the layout, then switch language. Explain that translated UI labels do not modify official source values.
