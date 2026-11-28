# Impact extraction and annotation protocol

Author Huang Danyang. Protocol version impact-v1, fixed before held-out sampling.

The unit is a mention of one in-schema impact in a complete KEV shortDescription. No case folding or text rewriting is applied to the evidence. Passage boundaries split at punctuation followed by whitespace, preserving Unicode code-point offsets in the original description. HTML is escaped only when displaying.

The ontology is task2/ontology.json. Mention IDs combine CVE, exact span and impact type. Entity IDs are impact:<TYPE>. This controlled vocabulary maps alternative expressions to a concept. It does not merge vendor or product identities. Remote code execution, generic code execution and command execution are separate concepts. A specific RCE match suppresses its nested generic code-execution match, so the same phrase is counted once. File upload does not establish code execution.

Authentication is authenticated, unauthenticated or unspecified. Store the exact qualifying phrase and offsets. If both are present in the same passage, leave scope unresolved. Conditions (when, if, requires, combined/chained) and modality (could, may, might, potential) are retained as source text. A source saying a vulnerability "could allow" an impact is a reported capability and may be accepted with modality. Statements expressly uncertain ("not confirmed", "unclear", "unknown whether") are unresolved. A negated impact is rejected. Regular-expression context checks have limited syntactic understanding, which is measured by human evaluation.

The baseline performs literal dictionary matches and records context attributes without using them to filter. The changed method uses the same dictionary and context attributes and adds conservative context gating for negation, uncertainty, another CVE, and attack-chain dependencies. These are a single controlled change: context eligibility. No enrichment from CWE or ransomware status is used.

A passage naming another CVE or chain/composition dependency leaves its impact relation unresolved for the context method. This intentionally loses some correctly attributed facts to avoid silent chain transfer. Unresolved mentions retain their proposed concept but have canonical_match=null, so no graph fact is emitted. Accepted assertions remain rule-generated candidates until human review. No claim of universal factual correctness is made.

## Strict evaluation, fixed in advance

Entity extraction item = (CVE, impact_type, exact start, exact end). Repeated identical keys count once. Relation item = (CVE, REPORTS_IMPACT, impact:<TYPE>, exact start, exact end, authentication). Relation direction and authentication must match. Multiple supported mentions can justify one graph edge, but remain distinct extraction evaluation items. No nested generic-code mention is annotated inside an RCE phrase.

Matching is scored on predicted mentions whose exact (CVE,start,end) occurs in the human entity list. Report correct canonical matches / total checked / unresolved predictions, with wrong resolved matches separately. Missed mentions contribute to entity recall. Unmatched predicted spans are excluded from the matching denominator and reported separately.

TP = set intersection, FP = prediction minus reference, FN = reference minus prediction. Precision and recall are 0 when their denominator is 0. F1 is 0 when P+R is 0. Report entity and relation scores separately. These conventions are used equally for both methods. Synthetic unit tests validate arithmetic and are not experimental evaluation results.

The human annotator must exhaustively identify in-schema mentions, allowed relations, canonical matches, qualifiers and offsets, including empty annotations for negative examples. Use the ontology patterns to understand the chosen mention boundaries. The human can add missed phrases matching the definitions even when rules do not recognize them. Explicitly review if the reported impact belongs to this CVE. Record comments for uncertain cases. No fixed accuracy threshold applies.

Reference approval and annotation are separate files and gates. Freeze the approved completed reference hash before final evaluation. Never tune rules using that reference. Corrections to predictions and final graph assertions are retained as separate audit records. The initial graph is labelled machine-extracted, human validation pending.
