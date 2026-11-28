# 人工参考集标注与最终评估操作说明

作者 Huang Danyang

1. 打开 task2/latest_run.txt，取得本轮 run_id。所有文件位于 results/task2/<run_id>/evaluation。
2. 将 reference_template.json 复制为 reference_completed.json。原模板保持原样。
3. 独立阅读每条 original_text，按 task2/docs/PROTOCOL.md 和 ontology.json 标注全部范围内影响。不要参考 baseline/context 的预测进行标注。
4. entities 每项填写 type、start、end。位置按 Python Unicode 字符计数，从 0 开始，end 不包含末字符。可用 task2/inspect_text.py 显示字符位置。中文和俄文翻译不能替代英文证据。
5. relations 每项填写 subject、relation、object、start、end、authentication。subject 是该样本 CVE，relation 为 REPORTS_IMPACT，object 为 impact:<TYPE>。authentication 为 authenticated、unauthenticated、unspecified。
6. matches 每项填写 start、end、impact_id。不能确定的规范实体填写 null，并在 notes 解释。必须覆盖每个实体提及。
7. 所有样本均需填写 reviewer、review_date，实际检查完成才将 status 改成 Confirmed。无范围内影响时三个数组可为空，但也要确认。对原文、CVE、源记录及抽样分层不作修改。
8. 在教授实际批准样本后，填写 approval.json 的 approved_by、date，将 status 改为 Approved。保留模板 SHA-256。
9. 从项目根目录运行 python -m task2.run evaluate。程序检查人工状态、样本身份、字段、端点和审批。通过后生成 metrics.json/csv、errors.json 和逐样本预测对照。检查 errors 中实际误报与漏报，完成原因解释。
10. 后续重新运行测试、界面截图和 python -m task2.package，使验收文件与报告素材反映新评估结果。

一个格式示意（仅解释结构，不是任何参考答案）：

entities
[{"type":"RCE","start":100,"end":121}]

relations
[{"subject":"CVE-YYYY-NNNN","relation":"REPORTS_IMPACT","object":"impact:RCE","start":100,"end":121,"authentication":"unspecified"}]

matches
[{"start":100,"end":121,"impact_id":"impact:RCE"}]

示意位置应替换为样本中的真实字符位置。提取规则未覆盖的同义表达仍应按定义人工标注，便于计算漏报。

当前状态为人工标注 Pending，教授批准 Pending。Task 1 的十条人工核验并不能替代 Task 2 的全文参考标注。
