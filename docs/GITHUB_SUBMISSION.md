# GitHub submission preparation

The release archive uses an explicit allowlist and contains code, tests, frozen CISA sources, exports, query results, source checks, verified screenshots and the report. It excludes installed dependencies, temporary tools, environment files and browser profiles. A local scan checks common private-key and token patterns and verifies that individual files fit the GitHub 100 MiB limit. Review course-material sharing rights and reviewer details before making the repository public.

1. Complete the ten human checks in MANUAL_SOURCE_REVIEW_CN.md and review the report status.
2. Extract Task1_GitHub_Ready.zip into an empty folder. Copy the completed reviewer worksheet and any refreshed acceptance files into that folder. Review the inventory in SUBMISSION_MANIFEST.json.
3. From the extracted folder, install the requirements and rerun the build and tests per README.md.
4. After approving publication, create an empty public repository under your GitHub account. In the extracted folder run git init -b main, git add ., git status, and git commit -m "Submit Task 1 knowledge graph". Review the staged files before committing.
5. Add the repository URL with git remote add origin <URL>, then run git push -u origin main. Open the public URL in a signed-out browser and submit it by the course procedure.
6. At the defense, use Defense_QA_CN_EN.md to trace a fact, explain SCHEMA identity choices, and demonstrate the queries and error handling.

No remote has been created or published by this audit.
