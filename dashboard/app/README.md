# Dashboard source

React, TypeScript and Vite source of the page in [`dashboard/`](../). To only view the dashboard, open `dashboard/index.html`; nothing has to be installed.

| Path | Contents |
|---|---|
| `src/views/` | The seven pages |
| `src/components/` | Tables, charts, search and labels |
| `src/dataset/evidence.json` | The data, written by `scripts/build-public-dashboard.py`; never edit it by hand |
| `src/dataset/validate.ts` | Checks the data when the page starts |
| `tests/` | Compare the data with the rule files, the validation matrix and the test reports, and render every page |
| `scripts/publish.mjs` | Copies the build to `dashboard/` |
| `scripts/privacy-scan.mjs` | Searches source and build for private identifiers |

## Commands

Node.js 22.12 or newer is needed. Run these in `dashboard/app`:

```bash
npm ci
npm run dev      # development server at http://127.0.0.1:5180
npm run check    # tests, build and privacy scan
npm run preview  # the built page at http://127.0.0.1:5180
```

The page loads nothing from other servers. A content security policy blocks every connection.

See [updating the dashboard](../../docs/updating-the-dashboard.md) for new evidence.
