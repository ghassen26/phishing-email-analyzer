# Local platform phase plan

1. Design system and layout. Deliver the bilingual navigation shell, themes, responsive layout and accessible file control around the existing analysis workflow.
2. Analysis and results. Move the existing server-rendered report to structured evidence. Display email-derived fields with textContent, isolate technical identifiers LTR and treat extracted HTML as inert text. Never render email markup, fetch remote content, activate evidence links or execute attachments. Keep the 25 MiB per-file limit. Add batch progress and per-file errors.
3. SQLite and cases. Before enabling any persistent write, enforce 127.0.0.1 binding in the server factory and require same-origin requests and CSRF protection on mutation endpoints. Use server-generated IDs, parameterized SQL and transactions. Persist evidence and a scoring-policy snapshot. Keep raw uploads transient.
4. Dashboard, IOCs and reports. Derive summaries and exports from stored evidence. Guard CSV fields against spreadsheet formula interpretation and keep report indicators inert.
5. Rules and settings. Version scoring changes for future cases, verify retention and confirmed deletion with test data, and update the README.

Each phase ends with pytest, browser checks, screenshots and analyst approval.
