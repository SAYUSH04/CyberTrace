# CyberTrace dashboard

React + Vite + TypeScript. Shows the case list and each case's report, evidence and audit log, and lets the
reviewer approve or reject the proposed action.

## Run it

You need Node.js 20 or newer. The backend must be running first (see the main README).

```bash
cd frontend
npm install        # first time only
npm run dev
```

Open http://localhost:5173. Vite forwards every `/api/...` call to the backend on port 8000.

## Pages

| Page | What it shows |
| --- | --- |
| Case list (`#/`) | All cases, newest first; cases waiting for review are marked. The tabs switch between real computers, the attack lab and practice cases. "Submit scenario alert" is there only with `DATA_MODE=demo`. |
| Case detail (`#/cases/<id>`) | Decision panel (when waiting for review), outcome, summary, confidence, proposed action, evidence check, claims with clickable evidence IDs, timeline, unknowns, threat intel, related log events, audit log |

The reviewer login is the `REVIEWER_USERNAME` / `REVIEWER_PASSWORD` from the backend's `.env`. The approval
sends the exact proposed action and target; the backend refuses anything else.

## Files

| File | Purpose |
| --- | --- |
| `src/types.ts` | TypeScript copies of the backend schemas. Update when a schema changes. |
| `src/api.ts` | Every backend call |
| `src/pages/CaseList.tsx`, `src/pages/CaseDetail.tsx` | The two pages |
| `src/components/ApprovalPanel.tsx` | Approve / reject form |
| `src/index.css` | All styles |

`npm run build` type-checks and builds into `dist/`.
