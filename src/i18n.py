"""Central UI translations. Source values and identifiers are never translated."""
LANGUAGES={'zh':'中文','en':'English','ru':'Русский'}
# key | Chinese | English | Russian
_TEXT='''
title|漏洞知识图谱|Vulnerability knowledge graph|Граф знаний об уязвимостях
subtitle|可追溯证据 · 多跳探索 · 官方冻结数据|Traceable evidence · Multi-hop exploration · Frozen official data|Проверяемые источники · Многошаговый поиск · Зафиксированные официальные данные
navigation|工作区|Workspace|Рабочая область
dashboard|数据概览|Dashboard|Обзор данных
graph|图谱探索|Graph explorer|Исследование графа
queries|Q1–Q3 查询|Q1–Q3 queries|Запросы Q1–Q3
evidence|来源证据|Source evidence|Исходные данные
quality|数据质量|Data quality|Качество данных
language|界面语言|Interface language|Язык интерфейса
Vendor|供应商|Vendor|Поставщик
Product|产品|Product|Продукт
Vulnerability|漏洞|Vulnerability|Уязвимость
Weakness|弱点类别|Weakness category|Категория слабости
LISTS|列出|Lists|Перечисляет
AFFECTED_BY|受漏洞影响|Affected by|Подвержен уязвимости
HAS_CWE|属于弱点类别|Has weakness category|Относится к категории CWE
records|官方漏洞记录|Official vulnerability records|Официальные записи об уязвимостях
nodes|节点|Nodes|Узлы
edges|有向关系|Directed relations|Направленные связи
coverage|关系证据覆盖率|Relation evidence coverage|Покрытие связей доказательствами
missing_cwe|缺失 CWE|Missing CWE|Без CWE
snapshot|冻结快照|Frozen snapshot|Зафиксированный снимок
version|数据版本|Catalog version|Версия каталога
entity_chart|实体构成|Entity composition|Состав сущностей
relation_chart|关系构成|Relation composition|Состав связей
status_chart|原始勒索软件状态|Original ransomware status|Исходный статус использования программами-вымогателями
count|数量|Count|Количество
type|类型|Type|Тип
status|原始状态|Original status|Исходный статус
Known|已确认（Known）|Confirmed (Known)|Подтверждено (Known)
Unknown|未确认（Unknown）|Unconfirmed (Unknown)|Не подтверждено (Unknown)
limitations|Unknown 不代表没有被利用；截止日期是 CISA 要求的处置期限。共享 CWE 不表示漏洞相同或产品直接关联。|Unknown does not mean no exploitation; dueDate is the CISA action deadline. A shared CWE does not imply identical vulnerabilities or direct product links.|Unknown не означает отсутствие эксплуатации; dueDate — срок выполнения мер CISA. Общая CWE не доказывает тождество уязвимостей или прямую связь продуктов.
raw|原始 JSON / 技术细节|Original JSON / technical details|Исходный JSON / технические сведения
search|搜索供应商、产品、CVE 或 CWE|Search vendor, product, CVE or CWE|Поиск поставщика, продукта, CVE или CWE
center|中心节点|Center node|Центральный узел
hops|邻居层数|Neighborhood depth|Глубина окрестности
limit|最多显示节点数|Maximum displayed nodes|Максимум отображаемых узлов
no_match|没有匹配结果。|No matches found.|Совпадений не найдено.
bounded|仅显示受限子图；完整查询结果可导出。|Only a bounded subgraph is displayed; full query results can be exported.|Показан ограниченный подграф; полные результаты можно экспортировать.
graph_help|拖动节点或空白区域，滚轮缩放；点击节点查看证据。拖动后位置自动保留。|Drag nodes or the background; scroll to zoom. Click a node for evidence. Dragged positions are retained.|Перетаскивайте узлы или фон; масштабируйте колесом мыши. Нажмите на узел для просмотра источников. Позиции сохраняются.
reset|重置视图|Reset view|Сбросить вид
pause|暂停布局|Pause layout|Приостановить раскладку
resume|恢复布局|Resume layout|Продолжить раскладку
pin|固定所选节点|Pin selected node|Закрепить выбранный узел
unpin|解除固定|Unpin selected node|Открепить узел
stable|布局已稳定|Layout is stable|Раскладка стабилизирована
moving|布局计算中（最多 4 秒）|Layout settling (up to 4 seconds)|Раскладка вычисляется (не более 4 секунд)
select_node|点击节点查看属性、关联节点及原始证据。|Select a node to inspect properties, neighbors and original evidence.|Выберите узел для просмотра свойств, соседей и исходных данных.
selected|所选节点|Selected node|Выбранный узел
neighbors|关联节点|Neighbors|Соседние узлы
source_records|关联原始记录|Linked source records|Связанные исходные записи
facts|字段级证据|Field-level evidence|Доказательства на уровне полей
source_note|以下内容是未经翻译的官方原始值。|The following values are untranslated official source data.|Ниже приведены официальные исходные значения без перевода.
query|选择查询|Select query|Выбор запроса
vendor|供应商|Vendor|Поставщик
vendor2|第二个供应商（Q2）|Second vendor (Q2)|Второй поставщик (Q2)
all|全部供应商|All vendors|Все поставщики
Q1_help|供应商 → 产品 → CVE → CWE；缺失 CWE 的漏洞保留为部分路径。|Vendor → Product → CVE → CWE; CVEs missing CWE remain as partial paths.|Поставщик → Продукт → CVE → CWE; при отсутствии CWE сохраняется неполный путь.
Q2_help|按共享 CWE 聚合不同供应商的完整路径，避免重复展开所有路径组合。|Group full paths from distinct vendors by shared CWE, avoiding redundant pair expansion.|Полные пути разных поставщиков сгруппированы по общей CWE без избыточного перечисления всех пар.
Q3_help|筛选原始状态严格等于 Known 的漏洞，并显示供应商、产品与日期。|Select records whose original status is exactly Known, with vendor, product and dates.|Отбираются записи с исходным статусом строго Known, с поставщиком, продуктом и датами.
results|查询结果|Query results|Результаты запроса
export_json|导出 JSON|Export JSON|Экспорт JSON
export_csv|导出 CSV|Export CSV|Экспорт CSV
path_index|高亮结果路径（从 0 开始）|Highlight result path (zero-based)|Выделить путь результата (с нуля)
path|关系路径|Relation path|Путь связей
paths|关联路径集合|Related paths|Связанные пути
cve|CVE 编号|CVE identifier|Идентификатор CVE
cwe|CWE 编号|CWE identifier|Идентификатор CWE
product|官方产品名称|Official product name|Официальное название продукта
dateAdded|加入日期|Date added|Дата добавления
dueDate|处置截止日期|Action deadline|Срок выполнения мер
vendor_id|供应商标识符|Vendor identifier|Идентификатор поставщика
vendor_count|不同供应商数|Distinct vendors|Различных поставщиков
record_index|原始记录索引|Source record index|Индекс исходной записи
evidence_ids|证据标识符|Evidence identifiers|Идентификаторы доказательств
original|官方原始记录|Official original record|Официальная исходная запись
source_url|来源链接|Source URL|Ссылка на источник
source_sha256|快照 SHA-256|Snapshot SHA-256|SHA-256 снимка
snapshot_sha256|快照 SHA-256|Snapshot SHA-256|SHA-256 снимка
inspect|查询证据 ID|Look up evidence ID|Поиск по ID доказательства
not_found|未找到该证据。|Evidence not found.|Доказательство не найдено.
evidence_id|证据 ID|Evidence ID|ID доказательства
pointer|原始数据位置|Source location|Расположение в источнике
source_fields|原始字段|Source fields|Исходные поля
original_values|原始字段值|Original field values|Исходные значения полей
subject|主体|Subject|Субъект
predicate|关系或属性|Predicate or property|Предикат или свойство
object|客体或值|Object or value|Объект или значение
transformation|转换规则|Transformation|Преобразование
passed|检查通过|Checks passed|Проверки пройдены
failed|检查失败|Checks failed|Проверки не пройдены
accepted|已接收记录|Accepted records|Принятые записи
rejected|拒绝记录|Rejected records|Отклонённые записи
duplicates|重复记录|Duplicate records|Дубликаты записей
missing|缺失字段统计|Missing-field counts|Число пропусков по полям
field|源字段|Source field|Исходное поле
pending|待人工核验|Pending human review|Ожидает ручной проверки
pending_notice|10 条候选记录仍为 Pending，必须由 Huang Danyang 对照原始来源后签署。自动化检查不等于人工核验。|Ten candidates remain Pending until Huang Danyang checks and signs them against the original sources. Automated checks are not human review.|Десять записей имеют статус Pending до проверки и подписи Huang Danyang по исходным данным. Автоматические проверки не заменяют ручную проверку.
checks|验证结果|Validation results|Результаты проверки
commands|重建与测试命令|Rebuild and test commands|Команды сборки и тестирования
glossary|术语说明|Terminology|Терминология
glossary_text|KG：知识图谱，以实体和关系组织知识。CVE：具体漏洞的统一编号。CWE：漏洞弱点的类别。KEV：CISA 已知被利用漏洞目录。多跳查询：沿多条领域关系连接实体。实体消歧：判断不同名称是否指向同一实体。数据溯源：追踪图谱事实到原始字段与快照。|KG: knowledge represented as entities and relations. CVE: an identifier for a specific vulnerability. CWE: a weakness category. KEV: CISA Known Exploited Vulnerabilities catalog. Multi-hop query: traversal across several domain relations. Entity resolution: deciding whether names refer to the same entity. Data provenance: tracing graph facts to source fields and a frozen snapshot.|KG: представление знаний через сущности и связи. CVE: идентификатор конкретной уязвимости. CWE: категория слабости. KEV: каталог CISA известных эксплуатируемых уязвимостей. Многошаговый запрос: обход нескольких предметных связей. Разрешение сущностей: определение, относятся ли названия к одной сущности. Происхождение данных: прослеживание фактов до исходных полей и снимка.
metrics_help|由冻结官方数据实际计算，非示例统计。|Computed from the frozen official dataset, not example statistics.|Вычислено по зафиксированным официальным данным, а не по примерам.
matched|快照哈希匹配|Snapshot hash matches|Хеш снимка совпадает
missing_status|未提供|Not supplied|Не указано
legend|实体图例|Entity legend|Легенда сущностей
highlight|所选查询路径已高亮|Selected query paths highlighted|Выбранные пути запроса выделены
physics_on|启用弹性|Enable elasticity|Включить упругость
physics_off|关闭弹性|Disable elasticity|Отключить упругость
restore|恢复布局|Restore layout|Восстановить раскладку
chain|CISA 官方记录 → 原始字段 → 图谱节点或关系 → 查询结果（Q1–Q3 使用证据 ID）|Official CISA record → Original field → Graph node or relation → Query result (Q1–Q3 reference evidence IDs)|Запись CISA → Исходное поле → Узел или связь → Результат запроса (Q1–Q3 ссылаются на ID доказательств)
performance|超过 100 个节点时默认采用稳定布局；可手动恢复模拟。|Above 100 nodes, the layout starts static; simulation can be resumed manually.|При числе узлов более 100 используется статичная раскладка; симуляцию можно включить вручную.
'''
TEXT={lang:{} for lang in LANGUAGES}
for line in _TEXT.strip().splitlines():
    key,*values=line.split('|')
    if len(values)!=3: raise ValueError(key)
    for lang,value in zip(LANGUAGES,values): TEXT[lang][key]=value

def tr(lang,key): return TEXT[lang][key]
def validate_translations():
    keys=set(TEXT['en'])
    return all(set(d)==keys and all(v.strip() and '\ufffd' not in v for v in d.values()) for d in TEXT.values())
