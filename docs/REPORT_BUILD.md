# Report reproduction

Run python scripts/generate_report.py at the root. The final PDF was compiled from docs/Task1_Report_Huang_Danyang.tex with Tectonic 0.17.0. The compiler exited 0. The produced PDF has eight pages and six embedded grayscale screenshots. The console log records a Fontconfig message and minor line-breaking warnings.

From docs, run:

```powershell
tectonic --keep-logs Task1_Report_Huang_Danyang.tex
```

The first run may download its TeX bundle. The screenshots are read from the sibling results/task1_full/ui_final directory. The final build log is results/task1_full/latex_final.log. Text and artifact hashes were checked with scripts/check_submission_report.py using pypdf.
