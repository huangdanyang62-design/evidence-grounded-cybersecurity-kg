# Windows 安装与运行
作者：Huang Danyang。先在项目目录执行 README 的 PowerShell 命令。推荐 Python 3.14；如 python 指向 Microsoft Store，使用实际 python.exe 完整路径。

本机可直接运行：
```powershell
$env:PYTHONPATH="$PWD/.deps"
& 'C:/Users/asus/AppData/Local/Programs/Python/Python314/python.exe' src/kevkg.py build
& 'C:/Users/asus/AppData/Local/Programs/Python/Python314/python.exe' -m pytest -q
& 'C:/Users/asus/AppData/Local/Programs/Python/Python314/python.exe' -m streamlit run src/app.py
```
浏览器打开 http://localhost:8501 。源数据已冻结，重建无需再次下载。不要执行下载脚本覆盖本次实验快照。

正式结果位于 results/task1_full；历史 sample、seed_check 不是完整实验。人工核验表 docs/manual_source_check.csv 的 Pending 必须由本人对照 data/raw 原始 JSON 后填写，不可直接批量改成通过。

答辩：展示 Dashboard 实测统计；Graph Explorer 搜索 CVE-2022-41082；Query Explorer 选 Cisco 执行 Q1，再检查 Q2 的 CWE-79，最后查看 Q3；在 Source Evidence 选同一 CVE，对比原始状态和 dueDate；展示 tests.log、validation.json 和 reimport_check.json。

三语升级：侧边栏选择 中文 / English / Русский。图谱点击节点可查看原始证据，可拖动、固定、缩放、暂停和重置。默认最多45个节点，最大150；超过100默认静态。切换语言保留控件状态，图谱状态按当前子图保存。原始事实不翻译。
弹性图谱操作见 docs/GRAPH_CONTROLS.md。

