"""Central translations for Task 2; original data and code identifiers stay literal."""
from task2.common import ROOT
from task2.extraction import ONTOLOGY
from i18n import TEXT, LANGUAGES

ROWS = '''
title|文本证据与漏洞影响|Text evidence and vulnerability impacts|Текстовые доказательства и последствия уязвимостей
stage|实验阶段|Experiment stage|Этап эксперимента
input|输入检查|Input checks|Проверка входных данных
protocol|提取与标注规范|Extraction protocol|Правила извлечения
reference|人工参考集|Human reference sample|Ручная эталонная выборка
baseline|基础方法|Baseline|Базовый метод
context|上下文改进|Context method|Контекстный метод
graph|扩展图谱|Extended graph|Расширенный граф
queries|Q1–Q5 查询|Q1–Q5 queries|Запросы Q1–Q5
evaluation|评估与错误分析|Evaluation and errors|Оценка и ошибки
tests|自动化测试|Automated tests|Автоматизированные тесты
pending|待完成|Pending|Ожидает выполнения
pending_reference|人工参考标注与教授批准待完成，最终准确率指标尚不可用。|Human reference annotations and teacher approval are pending. Final accuracy metrics are unavailable.|Ожидаются ручная разметка и одобрение преподавателя. Итоговые метрики пока недоступны.
machine_note|当前关系来自规则提取，人工验证待完成。|Relations are rule-extracted. Human validation is pending.|Связи извлечены правилами. Ручная проверка ожидается.
records|原始记录|Source records|Исходные записи
candidate_mentions|候选提及|Candidate mentions|Кандидатные упоминания
accepted|接受|Accepted|Принято
rejected|拒绝|Rejected|Отклонено
unresolved|未解决|Unresolved|Не разрешено
decision|处理决定|Decision|Решение
reason|处理原因|Reason|Причина
impact_type|影响类型|Impact type|Тип последствия
impact|漏洞影响|Impact|Последствие
mention|原文提及|Original mention|Исходное упоминание
authentication|认证条件|Authentication condition|Условие аутентификации
authenticated|需要认证|Authenticated|С аутентификацией
unauthenticated|无需认证|Unauthenticated|Без аутентификации
unspecified|未指明|Unspecified|Не указано
original|官方原始描述|Official original description|Официальное исходное описание
evidence|文本来源证据|Text provenance|Происхождение текстовых данных
raw|完整记录与技术细节|Full records and technical details|Полные записи и технические сведения
select_cve|选择 CVE|Select CVE|Выберите CVE
select_query|选择问题|Select query|Выберите запрос
all|全部|All|Все
results|结果|Results|Результаты
download_json|下载完整 JSON|Download full JSON|Скачать полный JSON
download_csv|下载完整 CSV|Download full CSV|Скачать полный CSV
nodes|节点|Nodes|Узлы
edges|关系|Relations|Связи
sample_id|样本编号|Sample ID|Номер примера
stratum|抽样分层|Sampling stratum|Слой выборки
status|状态|Status|Статус
vendor|供应商|Vendor|Поставщик
product|产品|Product|Продукт
cve|CVE|CVE|CVE
cwe|CWE|CWE|CWE
path|关联路径|Relationship path|Путь связей
path_label|关联路径|Relationship path|Путь связей
dateAdded|加入日期|Date added|Дата добавления
dueDate|处理截止日期|Action due date|Срок выполнения
method|方法|Method|Метод
start|起始位置|Start offset|Начальная позиция
end|结束位置|End offset|Конечная позиция
source|官方来源|Official source|Официальный источник
not_ready|本阶段尚未执行，结果文件待生成。|This stage has not run yet. Results are pending.|Этап ещё не выполнен. Результаты ожидаются.
matching|匹配示例|Matching examples|Примеры сопоставления
Q4_help|按影响类型查询产品→CVE→Impact，并显示原文证据。|Find Product → CVE → Impact paths with original text evidence.|Поиск путей Продукт → CVE → Последствие с исходным текстом.
Q5_help|连接 Known 原始状态与同一 CVE 的 RCE 文本证据。|Join the original Known flag with RCE text evidence for the same CVE.|Соединение статуса Known с текстовым подтверждением RCE для того же CVE.
protocol_note|规范、类型定义与严格评分标准保存在 task2/docs/PROTOCOL.md。|Protocol, type definitions and strict scoring rules are saved in task2/docs/PROTOCOL.md.|Правила, определения типов и критерии оценки сохранены в task2/docs/PROTOCOL.md.
reference_note|空白标注表需要本人填写全部实体、关系与匹配，并保留原文字偏移。|Complete every entity, relation and match in the blank worksheet, preserving original offsets.|Заполните все сущности, связи и сопоставления, сохраняя позиции в исходном тексте.
RCE|远程代码执行|Remote code execution|Удалённое выполнение кода
CODE_EXECUTION|代码执行|Code execution|Выполнение кода
COMMAND_EXECUTION|命令执行|Command execution|Выполнение команд
INFORMATION_DISCLOSURE|信息泄露|Information disclosure|Раскрытие информации
SPOOFING|欺骗|Spoofing|Подмена
AUTHENTICATION_BYPASS|认证绕过|Authentication bypass|Обход аутентификации
PRIVILEGE_ESCALATION|权限提升|Privilege escalation|Повышение привилегий
DENIAL_OF_SERVICE|拒绝服务|Denial of service|Отказ в обслуживании
FILE_WRITE|任意文件写入或上传|Arbitrary file write or upload|Произвольная запись или загрузка файлов
Impact|漏洞影响|Impact|Последствие
REPORTS_IMPACT|描述影响|Reports impact|Описывает последствие
vendor_count|供应商数量|Vendor count|Число поставщиков
conditions|条件|Conditions|Условия
modality|可能性表述|Modality|Модальность
'''
TRANSLATIONS = {lang: dict(TEXT[lang]) for lang in LANGUAGES}
for line in ROWS.strip().splitlines():
    key, zh, en, ru = line.split('|')
    for lang, value in zip(('zh', 'en', 'ru'), (zh, en, ru)):
        TRANSLATIONS[lang][key] = value


def validate():
    keys = set(TRANSLATIONS['en'])
    return all(set(values) == keys and all(v and '\ufffd' not in v for v in values.values())
               for values in TRANSLATIONS.values())
