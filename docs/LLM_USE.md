# LLM use disclosure

OpenAI Codex assisted with the implementation, test execution, interface and report. The final submission audit used GPT-6.1 Sol on 17 November 2026. Earlier exact model identifiers and sampling settings were unavailable. No model call is used by the graph builder or queries. CISA snapshot fields are the sole factual input. Saved source bytes, graph exports and the evidence ledger support reproduction and verification. Code and results were checked with pytest, source-record comparisons and browser tests.

Example instructions from the implementation conversation include building the initial graph from the complete frozen CISA snapshot, preserving field-level evidence, and checking the report against saved outputs. The final audit instructions included preserving Pending status for human verification and withholding public publication pending approval.
