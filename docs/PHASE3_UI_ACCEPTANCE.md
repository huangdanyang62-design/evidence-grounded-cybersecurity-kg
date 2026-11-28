# Phase 3 UI upgrade acceptance

- Central translations: src/i18n.py; Chinese, English and Russian; original evidence unchanged.
- Interface: src/app.py; persistent page/search/query/CVE state; dashboard charts and collapsible raw evidence.
- Graph: src/graph_ui.py; deterministic initial force layout, drag/zoom/pan, hover, click evidence, pin/unpin, reset, bounded dynamic resume, highlighted query paths.
- Defaults: 45 nodes, maximum 150, initial stable layout. Simulation is optional and time-bounded.
- Browser checks: results/task1_full/ui_upgrade/browser_checks.json. All three languages and Q1-Q3 checked; actual drag, click, zoom/state restoration, pin, pause/resume and path highlight passed; no page errors.
- Large graph: large_graph_checks.json; 150 nodes, pan and hover passed. Python HTML/layout generation measured 0.338 seconds in performance.json; this is not total browser latency.
- Screens: actual PNGs under results/task1_full/ui_upgrade; checked 1440, 1920 and 1366 widths.
- Tests: tests_upgrade.log/XML; 31 tests. Original 24 core tests remain included.
- Report: updated English visualization section, grayscale screenshots; PDF remains ReportLab-rendered, native LaTeX compilation unverified.
- Limitations: Streamlit-owned browser chrome (such as Deploy and built-in table tools) uses framework language. Application-owned navigation, labels, charts and messages are translated. Human review remains Pending.
## Final visualization verification

The browser run covered all five views in English, Chinese and Russian. Data Quality displayed no DeltaGenerator output. A 200-pixel drag in the real 100-node CWE-502 subgraph moved 71 first-hop and 28 second-hop neighbors by a mean of 401.74 and 155.20 graph units. Ten coordinate samples were captured during the drag. A separate run verified a pinned node remained stationary during an adjacent drag. Camera scale stayed constant during dragging. Reset view brought all of the tested subgraph's node centers within the canvas margin.

The renderer uses a local spring update with first- and second-hop weights 0.70 and 0.27, stiffness 0.16, velocity retention 0.76, a separation distance of 65 graph units, and a 22-unit per-frame component cap. The browser draws once per frame. Above 100 nodes, the initial mode is static. Barnes-Hut and ForceAtlas2 were not compared. Measurements in performance.json are Python layout/HTML generation times, not browser frame benchmarks.

Evidence: results/task1_full/ui_final/browser_checks.json, cwe502_motion.json and browser PNGs. The middle PNG was captured immediately after mouse release. During-drag evidence comes from the sampled coordinates. 31 pytest tests passed. Human source review remains Pending.
