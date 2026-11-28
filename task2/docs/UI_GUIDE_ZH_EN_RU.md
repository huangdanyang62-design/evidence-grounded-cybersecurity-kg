# 中英俄界面操作

中文
运行 python -m streamlit run task2/app.py --server.port 8772，浏览器打开 http://localhost:8772。顶部侧栏选择中文。实验阶段页提供输入检查、规范、参考样本、两种方法、扩展图谱、查询、评估和测试。选择 CVE 查看高亮原文。Q4 可以按影响筛选，Q5 连接原始 Known 状态与同一 CVE 的 RCE 证据。JSON/CSV 下载保留完整记录。

English
Run python -m streamlit run task2/app.py --server.port 8772 and open http://localhost:8772. Select English. Navigate through the experiment stages, choose a CVE and inspect the highlighted original passage. Q4 filters by impact. Q5 joins the original Known status with RCE evidence on the same CVE. Download full JSON or CSV. Human-reference evaluation remains Pending until annotation and approval are recorded.

Русский
Выполните python -m streamlit run task2/app.py --server.port 8772 и откройте http://localhost:8772. Выберите Русский. Разделы показывают этапы эксперимента, методы извлечения, расширенный граф, запросы и оценку. Выберите CVE для просмотра выделенного исходного текста. Q4 фильтрует по типу последствия. Q5 соединяет статус Known и текстовое подтверждение RCE для того же CVE. Полные данные доступны в JSON и CSV. Итоговая оценка ожидает ручной разметки и одобрения преподавателя.
