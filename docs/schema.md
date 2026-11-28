# Schema and identity

Vendor -> LISTS -> Product -> AFFECTED_BY -> Vulnerability -> HAS_CWE -> Weakness.
Vendor/Product/CVE/CWE are reusable domain entities supporting joins; dates, descriptions and ransomware status are properties. Impact and REPORTS_IMPACT are Task 2 only.
CVE and CWE IDs preserve exact canonical identifiers. Vendor IDs use cisa:vendor plus 24 hexadecimal SHA-256 characters of normalized label JSON. Product IDs hash vendor ID and normalized product label. Normalization collapses whitespace and casefolds; original labels and every source record remain in evidence. This is conservative source-label identity, not a claim of corporate equivalence. Multiple Products remains an ambiguous group.

Every node has entity evidence; every source property is attached to the corresponding CVE with field evidence; every edge has one or more assertion evidence IDs. Ledger entries include snapshot hash, URL, record pointer, original fields/values, subject/predicate/object and transformation. Product group flags derive from the product label. IDs/type metadata are deterministic implementation attributes, not new source claims.

Identical duplicate records are deduplicated; all records of a conflicting CVE are quarantined. Invalid CVE/CWE, dates, vendor/product or unsupported statuses quarantine the record. Missing CWE creates no Weakness edge. Missing status remains null/empty, separate from Known/Unknown. Repeated CWE values become one edge. Required dates are validated without interpreting dueDate as attack time.

Q1 retains CWE-missing CVEs as three-node partial paths with null cwe. Q2 groups all complete paths by CWE if two or more distinct vendor IDs occur, avoiding a quadratic expansion of equivalent vendor-pair combinations. Each pair can be reconstructed from two paths in the group. Q3 selects exact Known and returns one row per CVE.
